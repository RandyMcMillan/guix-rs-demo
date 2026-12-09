//! guix-rs demo CLI — phase 1: hashing and store paths.

use std::process::ExitCode;

use guix_rs::base32;
use guix_rs::hash::{sha256, to_hex};
use guix_rs::store_path::{fixed_output_path, sha256_from_hex, StoreName, DEFAULT_STORE_DIR};

fn usage() -> ExitCode {
    eprintln!(
        "usage:
  guix-rs hash <file>                      sha256 of a file (hex)
  guix-rs hash-b32 <file>                  sha256 of a file (nix base32, compressed)
  guix-rs fixed-path <name> <sha256-hex>   store path Guix assigns a download"
    );
    ExitCode::from(2)
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("hash") if args.len() == 3 => match read_file(&args[2]) {
            Ok(data) => {
                println!("{}", to_hex(&sha256(&data)));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        Some("hash-b32") if args.len() == 3 => match read_file(&args[2]) {
            Ok(data) => {
                println!(
                    "{}",
                    base32::encode(&guix_rs::hash::compress_hash(&sha256(&data), 20))
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        Some("fixed-path") if args.len() == 4 => {
            let name = match StoreName::new(&args[2]) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let hash = sha256_from_hex(&args[3]);
            let p = fixed_output_path(DEFAULT_STORE_DIR, &name, &hash, "out", false);
            println!("{}", p.to_string(DEFAULT_STORE_DIR));
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}
