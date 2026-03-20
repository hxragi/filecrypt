use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, rand_core::RngCore},
};
use argon2::{Argon2, Params, Version};
use clap::{Parser, Subcommand};
use rpassword::read_password;
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    path::PathBuf,
};

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = SALT_LEN + NONCE_LEN;

type AppError = Box<dyn std::error::Error>;

#[derive(Parser)]
#[command(
    name = "filecrypt",
    about = "AES-256-GCM file encryption with Argon2id key derivation"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Encrypt {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    Decrypt {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Encrypt { input, output } => {
            let password = prompt_password("Password: ");
            encrypt_file(&input, &output, &password)
        }
        Commands::Decrypt { input, output } => {
            let password = prompt_password("Password: ");
            decrypt_file(&input, &output, &password)
        }
    };
    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn prompt_password(prompt: &str) -> String {
    eprint!("{}", prompt);
    read_password().unwrap_or_default()
}

fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let params = Params::new(65536, 3, 1, Some(32)).expect("valid argon2 params");
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .expect("argon2 hashing failed");
    key
}

fn make_cipher(password: &str, salt: &[u8]) -> Aes256Gcm {
    let key_bytes = derive_key(password, salt);
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes))
}

fn encrypt_file(input: &PathBuf, output: &PathBuf, password: &str) -> Result<(), AppError> {
    let mut plaintext = Vec::new();
    BufReader::new(File::open(input)?).read_to_end(&mut plaintext)?;

    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let cipher = make_cipher(password, &salt);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_ref())
        .map_err(|_| "encryption failed")?;

    let mut w = BufWriter::new(File::create(output)?);
    w.write_all(&salt)?;
    w.write_all(&nonce)?;
    w.write_all(&ciphertext)?;
    w.flush()?;

    println!("Encrypted: {}", output.display());
    Ok(())
}

fn decrypt_file(input: &PathBuf, output: &PathBuf, password: &str) -> Result<(), AppError> {
    let mut data = Vec::new();
    BufReader::new(File::open(input)?).read_to_end(&mut data)?;

    if data.len() < HEADER_LEN + 16 {
        return Err("file is too short or not a filecrypt file".into());
    }

    let salt = &data[..SALT_LEN];
    let nonce = Nonce::from_slice(&data[SALT_LEN..HEADER_LEN]);
    let ciphertext = &data[HEADER_LEN..];

    let cipher = make_cipher(password, salt);
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "decryption failed: wrong password or corrupted file")?;

    let mut w = BufWriter::new(File::create(output)?);
    w.write_all(&plaintext)?;
    w.flush()?;

    println!("Decrypted: {}", output.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(name)
    }

    #[test]
    fn roundtrip() {
        let src = tmp("fc_src.txt");
        let enc = tmp("fc_enc.bin");
        let dec = tmp("fc_dec.txt");

        fs::write(&src, b"hello filecrypt").unwrap();
        encrypt_file(&src, &enc, "password").unwrap();
        decrypt_file(&enc, &dec, "password").unwrap();

        assert_eq!(fs::read(&src).unwrap(), fs::read(&dec).unwrap());

        for f in [&src, &enc, &dec] {
            let _ = fs::remove_file(f);
        }
    }

    #[test]
    fn wrong_password() {
        let src = tmp("fc_wp_src.txt");
        let enc = tmp("fc_wp_enc.bin");

        fs::write(&src, b"secret").unwrap();
        encrypt_file(&src, &enc, "correct").unwrap();

        assert!(decrypt_file(&enc, &tmp("fc_wp_dec.txt"), "wrong").is_err());

        for f in [&src, &enc] {
            let _ = fs::remove_file(f);
        }
    }

    #[test]
    fn corrupted_file() {
        let src = tmp("fc_cf_src.txt");
        let enc = tmp("fc_cf_enc.bin");

        fs::write(&src, b"data").unwrap();
        encrypt_file(&src, &enc, "password").unwrap();

        let mut data = fs::read(&enc).unwrap();
        data[30] ^= 0xFF;
        fs::write(&enc, &data).unwrap();

        assert!(decrypt_file(&enc, &tmp("fc_cf_dec.txt"), "password").is_err());

        for f in [&src, &enc] {
            let _ = fs::remove_file(f);
        }
    }

    #[test]
    fn too_short() {
        let short = tmp("fc_short.bin");

        fs::write(&short, b"tiny").unwrap();
        assert!(decrypt_file(&short, &tmp("fc_short_out.txt"), "password").is_err());

        let _ = fs::remove_file(&short);
    }
}
