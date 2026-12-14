use ed25519_dalek::SigningKey;
use std::{env, ffi::CString, fs::{self, File, OpenOptions}, io::{Read, Write}, os::unix::{fs::{DirBuilderExt, OpenOptionsExt}, io::AsRawFd}, path::{Path, PathBuf}, process::{Command, Stdio}};
use zeroize::Zeroizing;

pub fn validate_service(service: &str) -> Result<(), &'static str> {
    if service.is_empty() || service == "." || service.contains("..") || !service.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { return Err("invalid-service"); }
    Ok(())
}
fn binary() -> std::ffi::OsString { env::var_os("MGLA_KEYMAN_BIN").unwrap_or_else(|| "/vault/keyman/keyman".into()) }

struct ExchangeGuard { path: PathBuf, lock: Option<File>, mounted: bool, made_dir: bool }
impl ExchangeGuard {
    fn acquire() -> Result<Self, &'static str> {
        if let Some(root) = env::var_os("KEYMAN_ROOT") {
            let path = PathBuf::from(root).join("mnt/keyexchange");
            fs::create_dir_all(&path).map_err(|_| "exchange-directory-failed")?;
            return Ok(Self { path, lock: None, mounted: false, made_dir: false });
        }
        let lock = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open("/root/key/skeleton.key").map_err(|_| "exchange-lock-open-failed")?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 { return Err("exchange-lock-failed"); }
        let mut guard = Self { path: PathBuf::from("/mnt/keyexchange"), lock: Some(lock), mounted: false, made_dir: false };
        let info = fs::read("/proc/self/mountinfo").map_err(|_| "mountinfo-read-failed")?;
        let mut found = false;
        for line in info.split(|b| *b == b'\n') {
            let parts: Vec<_> = line.split(|b| *b == b' ').collect();
            if parts.get(4) == Some(&b"/mnt/keyexchange".as_slice()) {
                let sep = parts.iter().position(|p| *p == b"-").ok_or("mountinfo-invalid")?;
                if parts.get(sep + 1) != Some(&b"tmpfs".as_slice()) { return Err("exchange-not-tmpfs"); }
                found = true;
            }
        }
        if !found {
            match fs::DirBuilder::new().mode(0o700).create(&guard.path) {
                Ok(()) => guard.made_dir = true,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {},
                Err(_) => return Err("exchange-directory-failed"),
            }
            let target = CString::new("/mnt/keyexchange").unwrap();
            let tmpfs = CString::new("tmpfs").unwrap();
            let options = CString::new("mode=0700,size=1m").unwrap();
            if unsafe { libc::mount(tmpfs.as_ptr(), target.as_ptr(), tmpfs.as_ptr(), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, options.as_ptr().cast()) } != 0 { return Err("exchange-mount-failed"); }
            guard.mounted = true;
        }
        Ok(guard)
    }
    fn finish(&mut self) -> Result<(), &'static str> {
        if self.mounted {
            let target = CString::new("/mnt/keyexchange").unwrap();
            if unsafe { libc::umount2(target.as_ptr(), 0) } != 0 { return Err("exchange-unmount-failed"); }
            self.mounted = false;
            self.made_dir = true;
        }
        if self.made_dir {
            fs::remove_dir(&self.path).map_err(|_| "exchange-rmdir-failed")?;
            self.made_dir = false;
        }
        Ok(())
    }
}
impl Drop for ExchangeGuard {
    fn drop(&mut self) {
        let _ = self.finish();
        if let Some(lock) = &self.lock { unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN); } }
    }
}
struct ExportFileGuard(PathBuf);
impl ExportFileGuard {
    fn clean(&self) -> Result<(), &'static str> {
        let mut file = match OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&self.0) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err("export-wipe-open-failed"),
        };
        let meta = file.metadata().map_err(|_| "export-wipe-stat-failed")?;
        if !meta.is_file() { return Err("export-not-file"); }
        let mut left = meta.len();
        let zeros = [0u8; 4096];
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            file.write_all(&zeros[..n]).map_err(|_| "export-wipe-failed")?;
            left -= n as u64;
        }
        file.sync_data().map_err(|_| "export-sync-failed")?;
        fs::remove_file(&self.0).map_err(|_| "export-unlink-failed")?;
        Ok(())
    }
}
impl Drop for ExportFileGuard { fn drop(&mut self) { let _ = self.clean(); } }
fn export_path(exchange: &Path, service: &str) -> PathBuf { exchange.join(service) }
pub fn store_seed(service: &str, hex: &str) -> Result<(), &'static str> {
    validate_service(service)?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("invalid-seed"); }
    let mut exchange = ExchangeGuard::acquire()?;
    let data = Zeroizing::new(format!("username=\"mgla\"\npassword=\"{hex}\"\n"));
    let mut child = Command::new(binary()).args(["newkey", "--stdin", service]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|_| "keyman-start-failed")?;
    let written = child.stdin.take().ok_or("keyman-stdin-failed")?.write_all(data.as_bytes());
    let status = child.wait().map_err(|_| "keyman-wait-failed")?;
    if written.is_err() || !status.success() { return Err("keyman-store-failed"); }
    exchange.finish()?;
    Ok(())
}
pub fn borrow_seed(service: &str) -> Result<(SigningKey, Zeroizing<String>), &'static str> {
    validate_service(service)?;
    let mut exchange = ExchangeGuard::acquire()?;
    let path = export_path(&exchange.path, service);
    let file_guard = ExportFileGuard(path.clone());
    let status = Command::new(binary()).args(["export", "--scoped", service]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|_| "keyman-start-failed")?;
    if !status.success() { return Err("keyman-export-failed"); }
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path).map_err(|_| "export-open-failed")?;
    if !file.metadata().map_err(|_| "export-stat-failed")?.is_file() { return Err("export-not-file"); }
    let mut data = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file).take(1025).read_to_end(&mut data).map_err(|_| "export-read-failed")?;
    let prefix = b"username=\"mgla\"\npassword=\"";
    if data.len() != prefix.len() + 64 + 2 || !data.starts_with(prefix) || !data.ends_with(b"\"\n") { return Err("invalid-export"); }
    let raw = &data[prefix.len()..prefix.len()+64];
    if !raw.iter().all(u8::is_ascii_hexdigit) { return Err("invalid-export"); }
    let mut seed = Zeroizing::new([0u8; 32]);
    for (i, pair) in raw.chunks_exact(2).enumerate() {
        let digit = |b: u8| -> u8 { if b.is_ascii_digit() { b-b'0' } else { b.to_ascii_lowercase()-b'a'+10 } };
        seed[i] = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    let hex = Zeroizing::new(std::str::from_utf8(raw).map_err(|_| "invalid-export")?.to_owned());
    let key = SigningKey::from_bytes(&seed);
    drop(file);
    file_guard.clean()?;
    drop(file_guard);
    exchange.finish()?;
    Ok((key, hex))
}
