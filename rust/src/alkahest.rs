use crate::{mgla, schema};
use serde_json::{json, Value};
use std::io::{self, Read};

// The wire carries public operands only. Defensively scrub explicitly secret-named
// fields and possible 32-byte hex seeds before echoing any accepted envelope.
fn scrub(value: &mut Value, redacted: &mut bool) {
    match value {
        Value::Object(map) => for (key, value) in map.iter_mut() {
            let key = key.to_ascii_lowercase();
            if ["secret", "seed", "password", "passphrase", "private_key", "private-key", "credential", "token"].iter().any(|s| key.contains(s)) {
                *value = json!("[REDACTED]");
                *redacted = true;
            } else { scrub(value, redacted); }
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
fn emit(ok: bool, command: &str, mut intent: Value, mut envelope: Value, signal: Option<&str>, payload: Value) -> i32 {
    let mut redacted = false;
    scrub(&mut intent, &mut redacted);
    scrub(&mut envelope, &mut redacted);
    let receipt = json!({
        "schema": "mgla.receipt.v1", "ok": ok, "command": command,
        "intent_id": intent, "envelope": envelope,
        "observed": if ok { json!({"status":"observed"}) } else { json!({"blocker":signal}) },
        "could_change_to": null,
        "attempt": {"attempted": signal != Some("invalid-envelope") && signal != Some("mgla-keyman-door-pending-step2b"), "ok": ok},
        "final_receipt": {"ok":ok,"changed":false,"stamps":[]},
        "secret_free": true, "first_missing_signal": signal, "payload": payload,
        "redacted_fields": if redacted { vec!["envelope"] } else { Vec::<&str>::new() }
    });
    println!("{receipt}");
    if ok { 0 } else { 1 }
}
fn invalid() -> i32 { emit(false, "", Value::Null, Value::Null, Some("invalid-envelope"), Value::Null) }
pub fn run() -> i32 {
    let mut input = Vec::new();
    if io::stdin().take(65537).read_to_end(&mut input).is_err() || input.len() > 65536 { return invalid(); }
    let Ok(envelope) = serde_json::from_slice::<Value>(&input) else { return invalid(); };
    let Some(obj) = envelope.as_object() else { return invalid(); };
    if obj.get("schema").and_then(Value::as_str) != Some("mgla.command.v1") { return invalid(); }
    let Some(intent) = obj.get("intent_id").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) else { return invalid(); };
    let Some(command) = obj.get("transition").and_then(Value::as_str).filter(|s| schema::registry().command(s).is_some()) else { return invalid(); };
    let intent = json!(intent);
    if ["keygen", "keyline", "sign", "succeed"].contains(&command) {
        return emit(false, command, intent, envelope.clone(), Some("mgla-keyman-door-pending-step2b"), Value::Null);
    }
    let flags = obj.get("flags");
    let outcome: Result<Value, &'static str> = (|| match command {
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
            emit(ok, command, intent, envelope.clone(), if ok { None } else { Some("verification-failed") }, payload)
        }
        Err(signal) => emit(false, command, intent, envelope.clone(), Some(signal), Value::Null),
    }
}
