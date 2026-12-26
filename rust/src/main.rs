mod alkahest;
mod keyman_door;
mod mgla;
mod schema;

use serde_json::{json, Value};

const META: &[&str] = &["version", "schema", "alkahest"];

fn commands() -> Vec<(&'static str, Value)> {
    schema::registry().all().iter().filter_map(|(id, text)| {
        let name = id.strip_prefix("commands/")?;
        let seat = serde_json::from_str(text).expect("embedded command schema is valid JSON");
        Some((name, seat))
    }).collect()
}

fn required<'a>(seat: &'a Value, room: &str) -> Vec<&'a str> {
    seat[room]["required"].as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

fn choices() -> Vec<&'static str> {
    let mut names: Vec<_> = commands().into_iter().map(|(name, _)| name).collect();
    names.extend_from_slice(META);
    names
}

fn root_help() {
    println!("MGLA provides offline license attestation and key custody commands.");
    println!("Choose a command to inspect its inputs and use.");
    println!("\nCommands:");
    for (name, seat) in commands() {
        println!("  {name}: {}", seat["six_lines"]["struck"].as_str().unwrap_or(""));
    }
    println!("  {}", META.join("  "));
    println!("\nRun:\n  mgla schema\n  mgla sign --help\n  mgla version");
}

fn command_help(name: &str, seat: &Value) {
    let target = required(seat, "target");
    let flags = required(seat, "flags");
    println!("{}", seat["six_lines"]["struck"].as_str().unwrap_or(""));
    println!("Inspect the command schema for its complete input contract.");
    println!("\nRequired target operands: {}", if target.is_empty() { "none".to_owned() } else { target.join(", ") });
    println!("Required input fields: {}", if flags.is_empty() { "none".to_owned() } else { flags.join(", ") });
    if let Some(optional) = seat["flags"]["optional"].as_array() {
        for flag in optional.iter().filter_map(Value::as_str) {
            println!("Optional native flag: --{flag} <value>");
        }
    }
    if !flags.is_empty() {
        println!("Native stdin: newline-delimited records in the field order above; array fields take one record per item.");
    } else {
        println!("Native stdin: not required.");
    }
    println!("\nRun:\n  mgla schema commands/{name}\n  mgla {name} --help");
}

fn meta_help(name: &str) {
    match name {
        "version" => println!("Print the binary version identity.\nThis does not change state.\n\nTargets: none\n\nRun:\n  mgla version"),
        "schema" => println!("Print the embedded schema index or one schema.\nThis does not change state.\n\nSchemas: {}\n\nRun:\n  mgla schema\n  mgla schema commands/sign", schema::registry().all().iter().map(|(id, _)| *id).collect::<Vec<_>>().join(", ")),
        "alkahest" => println!("Run a command using a JSON envelope from stdin.\nThe result is a JSON receipt.\n\nCommands: {}\n\nRun:\n  mgla schema mgla.command.v1\n  mgla schema commands/sign", commands().iter().map(|(name, _)| *name).collect::<Vec<_>>().join(", ")),
        _ => unreachable!(),
    }
}

fn refusal(token: &str, reason: &str, options: Vec<&str>, next: Vec<String>) -> i32 {
    println!("{}", json!({"ok": false, "reason": reason, "offending_token": token, "valid_options": options, "next_commands": next}));
    2
}

fn help_token(s: &str) -> bool { matches!(s, "--help" | "-h" | "help") }

fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        println!("{}", json!({"commands": choices(), "next_commands": ["mgla --help", "mgla schema"]}));
        return 0;
    }
    if help_token(&args[0]) {
        if args.len() == 1 { root_help(); return 0; }
        if args.len() != 2 {
            return refusal(&args[2], "unexpected help argument", choices(), vec!["mgla --help".into()]);
        }
        let name = &args[1];
        if let Some((_, seat)) = commands().into_iter().find(|(verb, _)| *verb == name) {
            command_help(name, &seat); return 0;
        }
        if META.contains(&name.as_str()) { meta_help(name); return 0; }
        return refusal(name, "unknown command", choices(), vec!["mgla --help".into()]);
    }
    let verb = &args[0];
    let seat = commands().into_iter().find(|(name, _)| *name == verb).map(|(_, seat)| seat);
    if (seat.is_some() || META.contains(&verb.as_str())) && args.len() == 2 && help_token(&args[1]) {
        if let Some(seat) = &seat { command_help(verb, seat); } else { meta_help(verb); }
        return 0;
    }
    if let Some(seat) = &seat {
        let targets = required(seat, "target");
        if args.len() - 1 < targets.len() {
            return refusal(verb, "missing required target operands", targets, vec![format!("mgla {verb} --help"), format!("mgla schema commands/{verb}")]);
        }
    }
    match args {
        [verb] if verb == "version" => { std::hint::black_box(env!("MGLA_LIVENESS_MARKER")); println!("{}", json!({"binary":"mgla","source_sha":schema::registry().source_sha()})); 0 }
        [verb] if verb == "schema" => { print!("{}", schema::registry().index_json()); println!(); 0 }
        [verb, key] if verb == "schema" => {
            match schema::registry().get(key).or_else(|| schema::registry().command(key)) {
                Some(text) => { print!("{text}"); println!(); 0 },
                None => refusal(key, "unknown schema", schema::registry().all().iter().map(|(id, _)| *id).collect(), vec!["mgla schema".into()]),
            }
        }
        [verb] if verb == "alkahest" => alkahest::run(),
        [verb] if verb == "verify" => mgla::run_verify(),
        [verb] if verb == "license" => mgla::run_license(),
        [verb, service] if verb == "keygen" => mgla::run_keygen(service),
        [verb, service] if verb == "keyline" => mgla::run_keyline(service, None),
        [verb, service] if verb == "sign" => mgla::run_sign(service, None),
        [verb, service, flag, batch] if verb == "keyline" && flag == "--batch" => mgla::run_keyline(service, Some(batch)),
        [verb, service, flag, batch] if verb == "sign" && flag == "--batch" => mgla::run_sign(service, Some(batch)),
        [verb, old, new] if verb == "succeed" => mgla::run_succeed(old, new),
        _ => refusal(verb, "unknown command or invalid arguments", choices(), vec!["mgla --help".into()]),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args));
}
