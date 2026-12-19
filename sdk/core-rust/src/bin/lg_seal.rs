use licenguard_core::anti_tamper::load_app_secret;
use licenguard_core::crypto::{build_seal_aad, derive_feature_key, seal_blob};
use std::env;
use std::fs;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut product = String::new();
    let mut feature = String::new();
    let mut context = String::new();
    let mut input = String::new();
    let mut output = String::new();
    let mut secret_override: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        if i + 1 >= args.len() {
            eprintln!("missing value for argument '{flag}'");
            usage_and_exit();
        }
        let val = args[i + 1].clone();
        match flag {
            "--product" => product = val,
            "--feature" => feature = val,
            "--context" => context = val,
            "--in" => input = val,
            "--out" => output = val,
            "--secret" => secret_override = Some(val),
            _ => {
                eprintln!("unknown flag '{flag}'");
                usage_and_exit();
            }
        }
        i += 2;
    }

    if product.is_empty() || context.is_empty() || input.is_empty() || output.is_empty() {
        usage_and_exit();
    }

    let plain = fs::read(&input).unwrap_or_else(|e| {
        eprintln!("failed to read input '{input}': {e}");
        process::exit(1);
    });

    let embedded = load_app_secret();
    let secret_bytes = match secret_override {
        Some(ref s) => s.as_bytes(),
        None => embedded.as_slice(),
    };

    let key = derive_feature_key(secret_bytes, &product, &feature, &context);
    let aad = build_seal_aad(&product, &feature, &context);
    let sealed = seal_blob(&key, &aad, &plain).unwrap_or_else(|e| {
        eprintln!("seal failed: {e}");
        process::exit(1);
    });

    fs::write(&output, &sealed).unwrap_or_else(|e| {
        eprintln!("failed to write output '{output}': {e}");
        process::exit(1);
    });

    println!(
        "Sealed {} bytes -> {} ({} bytes) [product={}, feature={}, context={}]",
        plain.len(),
        output,
        sealed.len(),
        product.to_uppercase(),
        feature,
        context
    );
}

fn usage_and_exit() -> ! {
    eprintln!(
        "Usage: lg_seal --product <CODE> --feature <KEY> --context <CTX> --in <FILE> --out <FILE> [--secret <SECRET>]"
    );
    process::exit(2);
}
