//! saltcellar-sign: the maintainer's release-signing tool.
//!
//! ```text
//! saltcellar-sign keygen <folder>          writes release-key.secret and release-key.pub
//! saltcellar-sign sign <file>              writes <file>.sig; the secret key is read from
//!                                          the SALTCELLAR_SIGNING_KEY environment variable
//! saltcellar-sign verify <public> <file> <sig>
//! ```
//!
//! The secret key never appears on the command line or in output, so it
//! cannot leak into shell history or a CI log.

use std::{env, fs, path::Path, process::ExitCode};

use saltcellar_core::release;
use zeroize::Zeroizing;

const SECRET_VAR: &str = "SALTCELLAR_SIGNING_KEY";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["keygen", folder] => keygen(Path::new(folder)),
        ["sign", file] => sign(Path::new(file)),
        ["verify", public, file, sig] => verify(Path::new(public), Path::new(file), Path::new(sig)),
        _ => Err(
            "usage: saltcellar-sign keygen <folder> | sign <file> | verify <public> <file> <sig>"
                .into(),
        ),
    };
    match result {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn keygen(folder: &Path) -> Result<String, String> {
    let secret_path = folder.join("release-key.secret");
    let public_path = folder.join("release-key.pub");
    if secret_path.exists() || public_path.exists() {
        return Err(format!(
            "{} already holds a key; nothing was overwritten",
            folder.display()
        ));
    }
    let (secret, public) = release::generate();
    write_private(&secret_path, secret.as_bytes()).map_err(|err| err.to_string())?;
    fs::write(&public_path, public).map_err(|err| err.to_string())?;
    Ok(format!(
        "wrote {} (keep it secret) and {}",
        secret_path.display(),
        public_path.display()
    ))
}

fn sign(file: &Path) -> Result<String, String> {
    let secret =
        Zeroizing::new(env::var(SECRET_VAR).map_err(|_| format!("{SECRET_VAR} is not set"))?);
    let message = fs::read(file).map_err(|err| err.to_string())?;
    let signature = release::sign(&secret, &message).map_err(|err| err.to_string())?;
    let out = format!("{}.sig", file.display());
    fs::write(&out, signature).map_err(|err| err.to_string())?;
    Ok(format!("wrote {out}"))
}

fn verify(public: &Path, file: &Path, sig: &Path) -> Result<String, String> {
    let read = |path: &Path| fs::read(path).map_err(|err| format!("{}: {err}", path.display()));
    let public_hex =
        String::from_utf8(read(public)?).map_err(|_| "the public key is not text".to_string())?;
    let public = release::from_hex(public_hex.trim()).ok_or("the public key is not hex")?;
    release::verify(&public, &read(file)?, &read(sig)?).map_err(|err| err.to_string())?;
    Ok("signature OK: Ed25519 and ML-DSA-65 both verify".into())
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    std::io::Write::write_all(&mut options.open(path)?, bytes)
}
