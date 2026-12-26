use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroizing;
use crate::keyman_door;
use sha2::{digest::Output, Digest, Sha256};
use std::{fs, io::{self, Read}, process::Command};

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
fn key_id(public: &VerifyingKey) -> String { hex(&Sha256::digest(public.as_bytes()))[..16].to_owned() }
fn strip(mut line: &[u8]) -> &[u8] {
    while line.first().is_some_and(u8::is_ascii_whitespace) { line = &line[1..]; }
    while line.last().is_some_and(u8::is_ascii_whitespace) { line = &line[..line.len()-1]; }
    while line.last() == Some(&0) { line = &line[..line.len()-1]; }
    while line.last().is_some_and(u8::is_ascii_whitespace) { line = &line[..line.len()-1]; }
    line
}
pub fn parse_key(line: &[u8]) -> Result<VerifyingKey, &'static str> {
    let line = std::str::from_utf8(strip(line)).map_err(|_| "invalid-keyline")?;
    let mut parts = line.split('|');
    if parts.next() != Some("MGLA-KEY1") { return Err("invalid-keyline"); }
    let id = parts.next().and_then(|x| x.strip_prefix("key=")).ok_or("invalid-keyline")?;
    let pubpart = parts.next().and_then(|x| x.strip_prefix("pub=")).ok_or("invalid-keyline")?;
    if parts.next().is_some() { return Err("invalid-keyline"); }
    let raw = URL_SAFE_NO_PAD.decode(pubpart).map_err(|_| "invalid-public-key")?;
    let raw: [u8;32] = raw.try_into().map_err(|_| "invalid-public-key")?;
    let public = VerifyingKey::from_bytes(&raw).map_err(|_| "invalid-public-key")?;
    if key_id(&public) != id { return Err("key-id-mismatch"); }
    Ok(public)
}
pub fn verify_line(line: &[u8], public: &VerifyingKey) -> (&'static str, &'static str) {
    let line = strip(line);
    if !line.starts_with(b"MGLA1|") {
        return if line.starts_with(b"MGLA") { ("UNKNOWN", "format version beyond this verifier") } else { ("INVALID", "not an MGLA line") };
    }
    if !line.iter().all(|b| (0x20..=0x7e).contains(b)) { return ("INVALID", "non-printable character"); }
    let Some(pos) = line.windows(5).rposition(|x| x == b"|sig=") else { return ("INVALID", "missing signature field"); };
    let body = &line[..pos];
    let signature = &line[pos+5..];
    let fields: Vec<&[u8]> = body.split(|b| *b == b'|').collect();
    if fields.len() != 8 || fields[0] != b"MGLA1" { return ("INVALID", "field set or order is not MGLA1"); }
    for (field, name) in fields[1..].iter().zip([b"product=".as_slice(), b"band=", b"licensee=", b"grant=", b"issued=", b"expiry=", b"key="]) {
        if !field.starts_with(name) { return ("INVALID", "field set or order is not MGLA1"); }
    }
    if fields[7][4..] != *key_id(public).as_bytes() { return ("INVALID", "key id does not match the supplied public key"); }
    let Ok(sig) = URL_SAFE_NO_PAD.decode(signature) else { return ("INVALID", "malformed signature"); };
    let Ok(sig) = Signature::from_slice(&sig) else { return ("INVALID", "malformed signature"); };
    if public.verify(body, &sig).is_err() { return ("INVALID", "signature does not verify"); }
    ("VALID", "verified")
}
pub fn verify_records(keyline: &[u8], lines: &[&[u8]]) -> Result<Vec<(&'static str, &'static str)>, &'static str> {
    if lines.is_empty() { return Err("missing-lines"); }
    let key = parse_key(keyline)?;
    Ok(lines.iter().map(|line| verify_line(line, &key)).collect())
}
pub fn license(identity: &[u8], keyline: &[u8]) -> Result<String, &'static str> {
    let key = parse_key(keyline)?;
    if verify_line(identity, &key).0 != "VALID" { return Err("identity-not-valid"); }
    let out = Command::new("/usr/bin/findmnt").env_clear().args(["-n", "-o", "UUID", "--mountpoint", "/"]).output().map_err(|_| "root-uuid-unavailable")?;
    if !out.status.success() { return Err("root-uuid-unavailable"); }
    let uuid = std::str::from_utf8(&out.stdout).map_err(|_| "root-uuid-invalid")?.trim();
    if uuid.is_empty() || uuid.split_whitespace().count() != 1 || uuid.chars().any(char::is_control) { return Err("root-uuid-unavailable-or-ambiguous"); }
    let serial = fs::read_to_string("/sys/class/dmi/id/board_serial").unwrap_or_default();
    let serial = serial.trim();
    let lower = serial.to_ascii_lowercase();
    let placeholder = ["default", "to be filled", "not specified", "none", "n/a", "system serial"].iter().any(|p| lower.starts_with(p));
    let repeated = serial.chars().next().is_some_and(|first| serial.chars().all(|c| c == first));
    let serial = if placeholder || repeated { "" } else { serial };
    let mut digest = Sha256::new();
    digest.update(b"drive="); digest.update(uuid.as_bytes()); digest.update(b"\nboard="); digest.update(serial.as_bytes()); digest.update(b"\nline="); digest.update(identity);
    Ok(format!("license={}", hex(&digest.finalize())))
}
fn read_input() -> Result<Vec<u8>, &'static str> {
    let mut input = Vec::new();
    io::stdin().take(1024*1024 + 1).read_to_end(&mut input).map_err(|_| "stdin-read-failed")?;
    if input.len() > 1024*1024 { return Err("stdin-too-large"); }
    Ok(input)
}
pub fn run_verify() -> i32 {
    let result = (|| {
        let input = read_input()?;
        let mut records: Vec<&[u8]> = input.split(|b| *b == b'\n').collect();
        if input.last() == Some(&b'\n') { records.pop(); }
        if records.len() < 2 { return Err("missing-keyline-or-lines"); }
        let results = verify_records(records[0], &records[1..])?;
        let mut ok = true;
        for (verdict, reason) in results {
            if verdict == "INVALID" { println!("INVALID {reason}"); } else { println!("{verdict}"); }
            ok &= verdict == "VALID";
        }
        Ok(ok)
    })();
    match result { Ok(true) => 0, Ok(false) => 1, Err(e) => { eprintln!("{e}"); 1 } }
}
pub fn run_license() -> i32 {
    let result = (|| {
        let input = read_input()?;
        let mut records: Vec<&[u8]> = input.split(|b| *b == b'\n').collect();
        if input.last() == Some(&b'\n') { records.pop(); }
        if records.len() != 2 { return Err("expected-two-records"); }
        license(records[0], records[1])
    })();
    match result { Ok(value) => { println!("{value}"); eprintln!("mgla license: derived locally"); 0 }, Err(e) => { eprintln!("mgla license: {e}"); 1 } }
}

fn public_line(key: &SigningKey) -> (String, String) {
    let public = key.verifying_key();
    let id = key_id(&public);
    let line = format!("MGLA-KEY1|key={id}|pub={}", URL_SAFE_NO_PAD.encode(public.as_bytes()));
    (id, line)
}
fn validate_batch_id(batch_id: &str) -> Result<(), &'static str> {
    if !(1..=64).contains(&batch_id.len())
        || !batch_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid-batch-id");
    }
    Ok(())
}

fn derive_batch_key(master: &SigningKey, batch_id: &str) -> Result<SigningKey, &'static str> {
    validate_batch_id(batch_id)?;
    // RFC 2104: the fixed 32-byte Ed25519 seed is shorter than the SHA-256 block.
    const BLOCK_SIZE: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    let seed = master.as_bytes();
    key_block[..seed.len()].copy_from_slice(seed);
    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for (i, &byte) in key_block.iter().enumerate() {
        ipad[i] ^= byte;
        opad[i] ^= byte;
    }

    let mut inner = Zeroizing::new([0u8; 32]);
    let mut hash = Sha256::new();
    hash.update(&ipad[..]);
    hash.update(batch_id.as_bytes());
    hash.finalize_into(Output::<Sha256>::from_mut_slice(&mut inner[..]));

    let mut derived = Zeroizing::new([0u8; 32]);
    let mut hash = Sha256::new();
    hash.update(&opad[..]);
    hash.update(&inner[..]);
    hash.finalize_into(Output::<Sha256>::from_mut_slice(&mut derived[..]));
    Ok(SigningKey::from_bytes(&derived))
}

fn borrow_signing_key(service: &str, batch: Option<&str>) -> Result<(SigningKey, Zeroizing<String>), &'static str> {
    if let Some(batch_id) = batch {
        validate_batch_id(batch_id)?;
    }
    let (master, secret) = keyman_door::borrow_seed(service)?;
    let key = match batch {
        Some(batch_id) => derive_batch_key(&master, batch_id)?,
        None => master,
    };
    Ok((key, secret))
}

pub fn keyline_for_batch(service: &str, batch: Option<&str>) -> Result<(String, Zeroizing<String>), &'static str> {
    let (key, secret) = borrow_signing_key(service, batch)?;
    Ok((public_line(&key).1, secret))
}
pub fn sign_bodies_for_batch(service: &str, bodies: &[&[u8]], batch: Option<&str>) -> Result<(Vec<String>, Zeroizing<String>), &'static str> {
    if bodies.is_empty() || bodies.len() > 64 { return Err("invalid-body-count"); }
    let (key, secret) = borrow_signing_key(service, batch)?;
    let id = public_line(&key).0;
    for body in bodies {
        if body.len() > 16*1024 || !body.iter().all(|b| (0x20..=0x7e).contains(b)) { return Err("invalid-body"); }
        let fields: Vec<_> = body.split(|b| *b == b'|').collect();
        if fields.len() != 8 || fields[0] != b"MGLA1" { return Err("invalid-body"); }
        for (field, name) in fields[1..].iter().zip([b"product=".as_slice(), b"band=", b"licensee=", b"grant=", b"issued=", b"expiry=", b"key="]) {
            if !field.starts_with(name) { return Err("invalid-body"); }
        }
        if fields[7][4..] != *id.as_bytes() { return Err("key-id-mismatch"); }
    }
    let lines = bodies.iter().map(|body| format!("{}|sig={}", std::str::from_utf8(body).unwrap(), URL_SAFE_NO_PAD.encode(key.sign(body).to_bytes()))).collect();
    Ok((lines, secret))
}
pub fn keygen_for(service: &str) -> Result<(String, String, Zeroizing<String>), &'static str> {
    keyman_door::validate_service(service)?;
    if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 || ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "WOODPECKER", "BUILDKITE", "JENKINS_URL"].iter().any(|k| std::env::var_os(k).is_some()) { return Err("keygen-requires-tty-outside-ci"); }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *seed).map_err(|_| "random-failed")?;
    let mut secret = Zeroizing::new(String::with_capacity(64));
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for &byte in seed.iter() {
        secret.push(DIGITS[(byte >> 4) as usize] as char);
        secret.push(DIGITS[(byte & 15) as usize] as char);
    }
    let key = SigningKey::from_bytes(&seed);
    keyman_door::store_seed(service, &secret)?;
    let (id, line) = public_line(&key);
    Ok((id, line, secret))
}
pub fn succeed_for(old: &str, new: &str) -> Result<(String, Vec<Zeroizing<String>>), &'static str> {
    if old == new { return Err("identical-services"); }
    let (old_key, old_secret) = keyman_door::borrow_seed(old)?;
    let (new_key, new_secret) = keyman_door::borrow_seed(new)?;
    if old_key.verifying_key() == new_key.verifying_key() { return Err("identical-keys"); }
    let (old_id, _) = public_line(&old_key);
    let (new_id, _) = public_line(&new_key);
    let body = format!("MGLA-SUCC1|old={old_id}|new={new_id}|pub={}", URL_SAFE_NO_PAD.encode(new_key.verifying_key().as_bytes()));
    let line = format!("{body}|ssig={}", URL_SAFE_NO_PAD.encode(old_key.sign(body.as_bytes()).to_bytes()));
    Ok((line, vec![old_secret, new_secret]))
}
pub fn run_keygen(service: &str) -> i32 { match keygen_for(service) { Ok((_, line, _)) => { println!("{line}"); eprintln!("mgla keygen: key created"); 0 }, Err(e) => { eprintln!("mgla keygen: {e}"); 1 } } }
pub fn run_keyline(service: &str, batch: Option<&str>) -> i32 { match keyline_for_batch(service, batch) { Ok((line, _)) => { println!("{line}"); 0 }, Err(e) => { eprintln!("mgla keyline: {e}"); 1 } } }
pub fn run_sign(service: &str, batch: Option<&str>) -> i32 {
    let result = (|| { let mut input = Vec::new(); io::stdin().take(64 * (16 * 1024 + 1) + 1).read_to_end(&mut input).map_err(|_| "stdin-read-failed")?; if input.len() > 64 * (16 * 1024 + 1) { return Err("stdin-too-large"); } let mut records: Vec<&[u8]> = input.split(|b| *b == b'\n').collect(); if input.last() == Some(&b'\n') { records.pop(); } sign_bodies_for_batch(service, &records, batch) })();
    match result { Ok((lines, _)) => { for line in lines { println!("{line}"); } eprintln!("mgla sign: signed"); 0 }, Err(e) => { eprintln!("mgla sign: {e}"); 1 } }
}
pub fn run_succeed(old: &str, new: &str) -> i32 { match succeed_for(old, new) { Ok((line, _)) => { println!("{line}"); eprintln!("mgla succeed: signed"); 0 }, Err(e) => { eprintln!("mgla succeed: {e}"); 1 } } }
