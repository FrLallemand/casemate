use std::{
    env, fs,
    io::{self, Read, Write},
    iter,
};

use age::{
    DecryptError,
    secrecy::{SecretBox, SecretString},
};

#[derive(Debug)]
enum DecryptFileError {
    IOError(io::Error),
    DecryptError(DecryptError),
}

impl From<io::Error> for DecryptFileError {
    fn from(err: io::Error) -> Self {
        DecryptFileError::IOError(err)
    }
}

impl From<DecryptError> for DecryptFileError {
    fn from(err: DecryptError) -> Self {
        DecryptFileError::DecryptError(err)
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 4 {
        let action_argument = &args[1];
        let action = action_argument.as_str();

        let input_path = &args[2];
        let output_path = &args[3];

        match action {
            "encrypt" => {
                if let Some(passphrase) = request_password() {
                    match encrypt_file(input_path, output_path, passphrase) {
                        Ok(_) => println!("File encrypted successfully"),
                        Err(DecryptFileError::IOError(e)) => {
                            println!("An error occurred while writing file {:?}", e)
                        }
                        Err(DecryptFileError::DecryptError(e)) => {
                            println!("An error occurred during file encryption {:?}", e)
                        }
                    }
                }
            }
            "decrypt" => {
                if let Some(passphrase) = request_password() {
                    match decrypt_file(input_path, output_path, passphrase) {
                        Ok(_) => println!("File decrypted successfully"),
                        Err(DecryptFileError::IOError(e)) => {
                            println!("An error occurred while writing file {:?}", e)
                        }
                        Err(DecryptFileError::DecryptError(e)) => {
                            println!("An error occurred while decrypting file {:?}", e)
                        }
                    }
                }
            }
            _ => {}
        }
    } else {
        println!("missing arguments for input and output");
    }
}

fn request_password() -> Option<SecretBox<str>> {
    println!("New password for files");
    let mut password_input = String::new();
    match io::stdin().read_line(&mut password_input) {
        Ok(_) => {
            let passphrase: SecretBox<str> = SecretString::from(password_input);
            Some(passphrase)
        }
        Err(_) => None,
    }
}

fn encrypt_data(data: &[u8], passphrase: SecretBox<str>) -> Result<Vec<u8>, io::Error> {
    // Encrypt the plaintext to a ciphertext using the passphrase...
    let encryptor = age::Encryptor::with_user_passphrase(passphrase.clone());

    let mut encrypted = vec![];
    let mut writer = encryptor.wrap_output(&mut encrypted)?;
    writer.write_all(data)?;
    writer.finish()?;

    Ok(encrypted)
}

fn decrypt_data(data: &[u8], passphrase: SecretBox<str>) -> Result<Vec<u8>, DecryptError> {
    // Decrypt the encrypted data using the passphrase...
    let decryptor = age::Decryptor::new(&data[..])?;

    let mut decrypted = vec![];
    let mut reader = decryptor.decrypt(iter::once(&age::scrypt::Identity::new(passphrase) as _))?;
    reader.read_to_end(&mut decrypted)?;
    Ok(decrypted)
}

fn read_file(input_path: &str) -> Result<Vec<u8>, io::Error> {
    fs::read(input_path)
}

fn write_file(output_path: &str, data: Vec<u8>) -> Result<(), io::Error> {
    let mut output_file = fs::File::create_new(output_path)?;
    output_file.write_all(&data)
}

fn decrypt_file(
    input_path: &str,
    output_path: &str,
    passphrase: SecretBox<str>,
) -> Result<(), DecryptFileError> {
    let file_content = read_file(input_path)?;
    // Encrypt the plaintext to a ciphertext using the passphrase...
    let decrypted_data = decrypt_data(&file_content, passphrase)?;
    write_file(&output_path, decrypted_data)?;
    Ok(())
}

fn encrypt_file(
    input_path: &str,
    output_path: &str,
    passphrase: SecretBox<str>,
) -> Result<(), DecryptFileError> {
    let file_content = read_file(input_path)?;
    // Encrypt the plaintext to a ciphertext using the passphrase...
    let encrypted_data = encrypt_data(&file_content, passphrase)?;
    write_file(&output_path, encrypted_data)?;
    Ok(())
}
