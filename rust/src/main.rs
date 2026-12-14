mod alkahest;
mod keyman_door;
mod mgla;
mod schema;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.as_slice() {
        [verb] if verb == "version" => { std::hint::black_box(env!("MGLA_LIVENESS_MARKER")); println!("{}", serde_json::json!({"binary":"mgla","source_sha":schema::registry().source_sha()})); 0 }
        [verb] if verb == "schema" => { print!("{}", schema::registry().index_json()); println!(); 0 }
        [verb, key] if verb == "schema" => {
            match schema::registry().get(key).or_else(|| schema::registry().command(key)) {
                Some(text) => { print!("{text}"); println!(); 0 },
                None => { eprintln!("unknown schema: {key}"); 1 }
            }
        }
        [verb] if verb == "alkahest" => alkahest::run(),
        [verb] if verb == "verify" => mgla::run_verify(),
        [verb] if verb == "license" => mgla::run_license(),
        [verb, service] if verb == "keygen" => mgla::run_keygen(service),
        [verb, service] if verb == "keyline" => mgla::run_keyline(service),
        [verb, service] if verb == "sign" => mgla::run_sign(service),
        [verb, old, new] if verb == "succeed" => mgla::run_succeed(old, new),
        _ => { eprintln!("usage: mgla schema [id|command] | version | alkahest | keygen | keyline | sign | verify | license | succeed"); 2 }
    };
    std::process::exit(code);
}
