use crate::{mgla, schema};
use serde_json::{json, Value};
use std::io::{self, Read};
use zeroize::Zeroizing;

// The wire carries public operands only. Defensively scrub explicitly secret-named
// fields and possible 32-byte hex seeds before echoing any accepted envelope.
fn scrub(value: &mut Value, redacted: &mut bool) {
    match value {
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (key, mut value) in old {
                let name = key.to_ascii_lowercase();
                let secret_key = key.as_bytes().windows(64).any(|w| w.iter().all(u8::is_ascii_hexdigit));
                if ["secret", "seed", "password", "passphrase", "private_key", "private-key", "credential", "token"].iter().any(|s| name.contains(s)) {
                    value = json!("[REDACTED]");
                    *redacted = true;
                } else { scrub(&mut value, redacted); }
                if secret_key { *redacted = true; map.insert("[REDACTED]".to_owned(), value); } else { map.insert(key, value); }
            }
        },
        Value::Array(items) => for value in items { scrub(value, redacted); },
        Value::String(text) => {
            if text.as_bytes().windows(64).any(|w| w.iter().all(u8::is_ascii_hexdigit)) {
                *text = "[REDACTED]".to_owned();
                *redacted = true;
            }
        }
        _ => {}
    }
}
fn has_secret(text: &str, secrets: &[Zeroizing<String>]) -> bool {
    secrets.iter().any(|secret| !secret.is_empty() && text.as_bytes().windows(secret.len()).any(|window| window.eq_ignore_ascii_case(secret.as_bytes())))
}
fn scrub_payload(value: &mut Value, secrets: &[Zeroizing<String>], redacted: &mut bool) {
    match value {
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (key, mut value) in old {
                scrub_payload(&mut value, secrets, redacted);
                if has_secret(&key, secrets) { *redacted = true; map.insert("[REDACTED]".into(), value); }
                else { map.insert(key, value); }
            }
        }
        Value::Array(items) => for value in items { scrub_payload(value, secrets, redacted); },
        Value::String(text) if has_secret(text, secrets) => { *text = "[REDACTED]".into(); *redacted = true; }
        _ => {}
    }
}
fn emit(ok: bool, command: &str, mut intent: Value, mut envelope: Value, signal: Option<&str>, mut payload: Value, secrets: &[Zeroizing<String>]) -> i32 {
    let mut redacted = false;
    scrub(&mut intent, &mut redacted);
    scrub(&mut envelope, &mut redacted);
    scrub_payload(&mut payload, secrets, &mut redacted);
    let receipt = json!({
        "schema": "mgla.receipt.v1", "ok": ok, "command": command,
        "intent_id": intent, "envelope": envelope,
        "observed": if ok { json!({"status":"observed"}) } else { json!({"blocker":signal}) },
        "could_change_to": null,
        "attempt": {"attempted": signal != Some("invalid-envelope"), "ok": ok},
        "final_receipt": {"ok":ok,"changed":false,"stamps":[]},
        "secret_free": true, "first_missing_signal": signal, "payload": payload,
        "redacted_fields": if redacted { vec!["envelope"] } else { Vec::<&str>::new() }
    });
    println!("{receipt}");
    if ok { 0 } else { 1 }
}
fn invalid() -> i32 { emit(false, "", Value::Null, Value::Null, Some("invalid-envelope"), Value::Null, &[]) }

fn batch_flag(flags: Option<&Value>) -> Result<Option<&str>, &'static str> {
    match flags.and_then(|value| value.get("batch")) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(batch)) => Ok(Some(batch)),
        Some(_) => Err("invalid-batch-id"),
    }
}

pub fn run() -> i32 {
    let mut input = Vec::new();
    const MAX_ENVELOPE: usize = 8 * 1024 * 1024;
    if io::stdin().take((MAX_ENVELOPE + 1) as u64).read_to_end(&mut input).is_err() || input.len() > MAX_ENVELOPE { return invalid(); }
    let Ok(envelope) = serde_json::from_slice::<Value>(&input) else { return invalid(); };
    let Some(obj) = envelope.as_object() else { return invalid(); };
    if obj.get("schema").and_then(Value::as_str) != Some("mgla.command.v1") { return invalid(); }
    let Some(intent) = obj.get("intent_id").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) else { return invalid(); };
    let Some(command) = obj.get("transition").and_then(Value::as_str).filter(|s| schema::registry().command(s).is_some()) else { return invalid(); };
    let intent = json!(intent);
    let flags = obj.get("flags");
    let mut secrets: Vec<Zeroizing<String>> = Vec::new();
    let outcome: Result<Value, &'static str> = (|| match command {
        "keygen" => {
            let service = obj.get("target").and_then(|v| v.get("service")).and_then(Value::as_str).ok_or("missing-service")?;
            let (id, line, secret) = mgla::keygen_for(service)?;
            secrets.push(secret);
            Ok(json!({"key_id":id,"keyline":line}))
        }
        "keyline" => {
            let service = obj.get("target").and_then(|v| v.get("service")).and_then(Value::as_str).ok_or("missing-service")?;
            let (line, secret) = mgla::keyline_for_batch(service, batch_flag(flags)?)?;
            secrets.push(secret);
            Ok(json!({"keyline":line}))
        }
        "sign" => {
            let service = obj.get("target").and_then(|v| v.get("service")).and_then(Value::as_str).ok_or("missing-service")?;
            let batch = batch_flag(flags)?;
            let bodies = flags.and_then(|v| v.get("bodies")).and_then(Value::as_array).ok_or("missing-bodies")?;
            let bodies: Vec<&[u8]> = bodies.iter().map(|v| v.as_str().map(str::as_bytes).ok_or("invalid-body")).collect::<Result<_,_>>()?;
            let (lines, secret) = mgla::sign_bodies_for_batch(service, &bodies, batch)?;
            secrets.push(secret);
            if lines.iter().any(|line| has_secret(line, &secrets)) { return Err("secret-collision"); }
            Ok(json!({"lines":lines}))
        }
        "succeed" => {
            let target = obj.get("target").and_then(Value::as_object).ok_or("missing-target")?;
            let old = target.get("old_service").and_then(Value::as_str).ok_or("missing-old-service")?;
            let new = target.get("new_service").and_then(Value::as_str).ok_or("missing-new-service")?;
            let (line, borrowed) = mgla::succeed_for(old, new)?;
            secrets.extend(borrowed);
            Ok(json!({"succession":line}))
        }
        "verify" => {
            let flags = flags.and_then(Value::as_object).ok_or("missing-flags")?;
            let key = flags.get("keyline").and_then(Value::as_str).ok_or("missing-keyline")?;
            let lines = flags.get("lines").and_then(Value::as_array).ok_or("missing-lines")?;
            let lines: Vec<&[u8]> = lines.iter().map(|v| v.as_str().map(str::as_bytes).ok_or("invalid-line")).collect::<Result<_,_>>()?;
            let results = mgla::verify_records(key.as_bytes(), &lines)?;
            let ok = results.iter().all(|(v, _)| *v == "VALID");
            let verdicts: Vec<Value> = results.iter().map(|(verdict, reason)| json!({"verdict": verdict, "reason": reason})).collect();
            Ok(json!({"verdicts":verdicts,"all_valid":ok}))
        }
        "license" => {
            let flags = flags.and_then(Value::as_object).ok_or("missing-flags")?;
            let identity = flags.get("identity_line").and_then(Value::as_str).ok_or("missing-identity-line")?;
            let key = flags.get("keyline").and_then(Value::as_str).ok_or("missing-keyline")?;
            if identity.contains('\n') || key.contains('\n') { return Err("invalid-record"); }
            Ok(json!({"license":mgla::license(identity.as_bytes(), key.as_bytes())?}))
        }
        _ => Err("unknown-command"),
    })();
    match outcome {
        Ok(payload) => {
            let ok = payload.get("all_valid").and_then(Value::as_bool).unwrap_or(true);
            emit(ok, command, intent, envelope.clone(), if ok { None } else { Some("verification-failed") }, payload, &secrets)
        }
        Err(signal) => emit(false, command, intent, envelope.clone(), Some(signal), Value::Null, &secrets),
    }
}
