use ed25519_dalek::SigningKey;
use std::{env, fs::OpenOptions, io::{Read, Write}, os::unix::fs::OpenOptionsExt, path::PathBuf, process::{Command, Stdio}};
use zeroize::Zeroizing;

pub fn validate_service(service: &str) -> Result<(), &'static str> {
    if service.is_empty() || service == "." || service.contains("..") || !service.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { return Err("invalid-service"); }
    Ok(())
}
fn binary() -> std::ffi::OsString { env::var_os("MGLA_KEYMAN_BIN").unwrap_or_else(|| "/vault/keyman/keyman".into()) }

fn export_path(service: &str) -> PathBuf {
    env::var_os("KEYMAN_ROOT").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
        .join("mnt/keyexchange").join(service)
}
pub fn store_seed(service: &str, hex: &str) -> Result<(), &'static str> {
    validate_service(service)?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("invalid-seed"); }
    let data = Zeroizing::new(format!("username=\"mgla\"\npassword=\"{hex}\"\n"));
    let mut child = Command::new(binary()).args(["newkey", "--stdin", service]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|_| "keyman-start-failed")?;
    let written = child.stdin.take().ok_or("keyman-stdin-failed")?.write_all(data.as_bytes());
    let status = child.wait().map_err(|_| "keyman-wait-failed")?;
    if written.is_err() || !status.success() { return Err("keyman-store-failed"); }
    Ok(())
}
pub fn borrow_seed(service: &str) -> Result<(SigningKey, Zeroizing<String>), &'static str> {
    validate_service(service)?;
    let path = export_path(service);
    let status = Command::new(binary()).args(["export", service]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|_| "keyman-start-failed")?;
    if !status.success() { return Err("keyman-export-failed"); }
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path).map_err(|_| "export-open-failed")?;
    if !file.metadata().map_err(|_| "export-stat-failed")?.is_file() { return Err("export-not-file"); }
    let mut data = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file).take(1025).read_to_end(&mut data).map_err(|_| "export-read-failed")?;
    drop(file);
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
    Ok((key, hex))
}
