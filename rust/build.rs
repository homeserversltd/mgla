use serde_json::Value;
use std::{collections::BTreeSet, env, fs, path::Path, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=MGLA_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=CI_COMMIT_SHA");
    // Git's branch pointer changes even when the source files do not.
    for name in ["HEAD", "packed-refs"] {
        if let Ok(output) = Command::new("git").args(["rev-parse", "--git-path", name]).output() {
            if output.status.success() {
                if let Ok(path) = String::from_utf8(output.stdout) {
                    println!("cargo:rerun-if-changed={}", path.trim());
                }
            }
        }
    }
    if let Ok(output) = Command::new("git").args(["symbolic-ref", "-q", "HEAD"]).output() {
        if output.status.success() {
            if let Ok(reference) = String::from_utf8(output.stdout) {
                if let Ok(path) = Command::new("git").args(["rev-parse", "--git-path", reference.trim()]).output() {
                    if path.status.success() {
                        if let Ok(path) = String::from_utf8(path.stdout) {
                            println!("cargo:rerun-if-changed={}", path.trim());
                        }
                    }
                }
            }
        }
    }
    println!("cargo:rerun-if-changed=../schema/index.json");
    println!("cargo:rerun-if-changed=../schema");
    let root = Path::new("../schema");
    let index = fs::read_to_string(root.join("index.json")).expect("schema index");
    let value: Value = serde_json::from_str(&index).expect("valid index JSON");
    let entries = value["schemas"].as_array().expect("indexed schemas");
    assert_eq!(entries.len(), 8, "eight indexed schema seats");
    let mut ids = BTreeSet::new();
    let mut commands = BTreeSet::new();
    let mut cooked = String::new();
    for entry in entries {
        let id = entry["id"].as_str().expect("schema id");
        let path = entry["path"].as_str().expect("schema path");
        assert!(ids.insert(id.to_owned()), "duplicate schema id");
        assert!(!path.starts_with('/') && !path.split('/').any(|p| p == ".."), "unsafe schema path");
        println!("cargo:rerun-if-changed=../schema/{path}");
        let text = fs::read_to_string(root.join(path)).expect("schema file");
        let schema: Value = serde_json::from_str(&text).expect("valid schema JSON");
        match entry["kind"].as_str() {
            Some("envelope") => {
                assert_eq!(id, "mgla.command.v1");
                assert_eq!(schema["schema"], id);
                assert_eq!(schema["kernel"]["required"], serde_json::json!(["schema", "intent_id", "transition"]));
                assert_eq!(schema["rooms"]["kernel"]["fields"], serde_json::json!(["schema", "intent_id", "transition", "version", "timestamp"]));
            }
            Some("receipt") => {
                assert_eq!(id, "mgla.receipt.v1");
                assert_eq!(schema["schema"], id);
                assert_eq!(schema["fields"]["secret_free"]["const"], true);
            }
            Some("command") => {
                let command = entry["command"].as_str().expect("command name");
                assert!(commands.insert(command.to_owned()), "duplicate command");
                assert_eq!(id, format!("commands/{command}"));
                assert_eq!(schema["schema"], "mgla.command.v1");
                assert_eq!(schema["command"], command);
                assert_eq!(schema["path"], id);
                assert_eq!(schema["returns"]["receipt_schema"], "mgla.receipt.v1");
            }
            _ => panic!("invalid schema kind"),
        }
        cooked.push_str(&format!("({id:?}, {text:?}),\n"));
    }
    let expected: BTreeSet<_> = ["keygen", "keyline", "sign", "verify", "license", "succeed"].into_iter().map(str::to_owned).collect();
    assert_eq!(commands, expected);
    assert!(ids.contains("mgla.command.v1") && ids.contains("mgla.receipt.v1"));
    let sha = env::var("MGLA_BUILD_SHA").ok().filter(|s| !s.trim().is_empty()).or_else(|| {
        env::var("CI_COMMIT_SHA").ok().filter(|s| !s.trim().is_empty())
    }).or_else(|| {
        Command::new("git").args(["rev-parse", "HEAD"]).output().ok().filter(|o| o.status.success()).and_then(|o| String::from_utf8(o.stdout).ok()).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
    }).unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=MGLA_LIVENESS_MARKER=mgla.liveness.v1{sha}");
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).join("embedded_schemas.rs");
    fs::write(out, format!("pub const SCHEMA_INDEX_JSON: &str = {index:?};\npub const EMBEDDED_SCHEMAS: &[(&str, &str)] = &[\n{cooked}];\npub const BUILD_SOURCE_SHA: &str = {sha:?};\n")).expect("write cooked schema");
}
