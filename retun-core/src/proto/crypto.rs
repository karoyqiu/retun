use aes_gcm::aead::Aead;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit};
use chacha20poly1305::{KeyInit as ChaKeyInit, XChaCha20Poly1305, XNonce};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption failed: {0}")]
    Encrypt(String),
    #[error("decryption failed: {0}")]
    Decrypt(String),
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("nonce overflow")]
    NonceOverflow,
}

pub const AES_256_GCM: &str = "aes-256-gcm";
pub const XCHACHA20_POLY1305: &str = "xchacha20-poly1305";

pub fn derive_session_key(
    token: &str,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(token.as_bytes());
    hasher.update(client_random);
    hasher.update(server_random);
    *hasher.finalize().as_bytes()
}

impl std::fmt::Debug for SessionCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCrypto")
            .field("encrypt_counter", &self.encrypt_counter)
            .field("decrypt_counter", &self.decrypt_counter)
            .finish()
    }
}

pub struct SessionCrypto {
    cipher: Cipher,
    encrypt_counter: u64,
    decrypt_counter: u64,
}

enum Cipher {
    Aes256Gcm(Aes256Gcm),
    XChaCha20Poly1305(XChaCha20Poly1305),
}

impl SessionCrypto {
    pub fn new(algorithm: &str, key: &[u8; 32]) -> Result<Self, CryptoError> {
        let cipher = match algorithm {
            AES_256_GCM => {
                let key = aes_gcm::Key::<Aes256Gcm>::from_slice(key);
                Cipher::Aes256Gcm(Aes256Gcm::new(key))
            }
            XCHACHA20_POLY1305 => {
                let key = chacha20poly1305::Key::from_slice(key);
                Cipher::XChaCha20Poly1305(XChaCha20Poly1305::new(key))
            }
            _ => return Err(CryptoError::UnsupportedAlgorithm(algorithm.into())),
        };
        Ok(Self {
            cipher,
            encrypt_counter: 0,
            decrypt_counter: 0,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let counter = self.encrypt_counter;
        self.encrypt_counter = self
            .encrypt_counter
            .checked_add(1)
            .ok_or(CryptoError::NonceOverflow)?;
        match &self.cipher {
            Cipher::Aes256Gcm(c) => {
                let nonce = aes_nonce_from_counter(counter);
                c.encrypt(&nonce, plaintext)
                    .map_err(|e| CryptoError::Encrypt(e.to_string()))
            }
            Cipher::XChaCha20Poly1305(c) => {
                let nonce = chacha_nonce_from_counter(counter);
                c.encrypt(&nonce, plaintext)
                    .map_err(|e| CryptoError::Encrypt(e.to_string()))
            }
        }
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let counter = self.decrypt_counter;
        self.decrypt_counter = self
            .decrypt_counter
            .checked_add(1)
            .ok_or(CryptoError::NonceOverflow)?;
        match &self.cipher {
            Cipher::Aes256Gcm(c) => {
                let nonce = aes_nonce_from_counter(counter);
                c.decrypt(&nonce, ciphertext)
                    .map_err(|e| CryptoError::Decrypt(e.to_string()))
            }
            Cipher::XChaCha20Poly1305(c) => {
                let nonce = chacha_nonce_from_counter(counter);
                c.decrypt(&nonce, ciphertext)
                    .map_err(|e| CryptoError::Decrypt(e.to_string()))
            }
        }
    }
}

fn aes_nonce_from_counter(counter: u64) -> GenericArray<u8, U12> {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_be_bytes());
    GenericArray::from(nonce_bytes)
}

fn chacha_nonce_from_counter(counter: u64) -> XNonce {
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes[16..24].copy_from_slice(&counter.to_be_bytes());
    XNonce::from(nonce_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_deterministic() {
        let key1 = derive_session_key("token", &[1u8; 32], &[2u8; 32]);
        let key2 = derive_session_key("token", &[1u8; 32], &[2u8; 32]);
        assert_eq!(key1, key2);
    }

    #[test]
    fn derive_key_differs_for_different_tokens() {
        let key1 = derive_session_key("token1", &[1u8; 32], &[2u8; 32]);
        let key2 = derive_session_key("token2", &[1u8; 32], &[2u8; 32]);
        assert_ne!(key1, key2);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_aes() {
        let key = derive_session_key("test-token", &[1u8; 32], &[2u8; 32]);
        let mut crypto = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let plaintext = b"hello world";
        let encrypted = crypto.encrypt(plaintext).unwrap();
        assert_ne!(&encrypted[..], plaintext);
        let decrypted = crypto.decrypt(&encrypted).unwrap();
        assert_eq!(&decrypted[..], plaintext);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_chacha() {
        let key = derive_session_key("test-token", &[1u8; 32], &[2u8; 32]);
        let mut crypto = SessionCrypto::new(XCHACHA20_POLY1305, &key).unwrap();
        let plaintext = b"hello world";
        let encrypted = crypto.encrypt(plaintext).unwrap();
        let decrypted = crypto.decrypt(&encrypted).unwrap();
        assert_eq!(&decrypted[..], plaintext);
    }

    #[test]
    fn wrong_key_fails_decrypt() {
        let key1 = derive_session_key("token1", &[1u8; 32], &[2u8; 32]);
        let key2 = derive_session_key("token2", &[1u8; 32], &[2u8; 32]);
        let mut encryptor = SessionCrypto::new(AES_256_GCM, &key1).unwrap();
        let mut decryptor = SessionCrypto::new(AES_256_GCM, &key2).unwrap();
        let encrypted = encryptor.encrypt(b"secret").unwrap();
        assert!(decryptor.decrypt(&encrypted).is_err());
    }

    #[test]
    fn decrypt_rejects_replay() {
        let key = derive_session_key("token", &[1u8; 32], &[2u8; 32]);
        let mut crypto = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let encrypted = crypto.encrypt(b"msg1").unwrap();
        let _ = crypto.encrypt(b"msg2").unwrap();
        let mut replay = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let _ = replay.decrypt(&encrypted).unwrap();
        let encrypted_again = replay.encrypt(b"msg3").unwrap();
        assert!(replay.decrypt(&encrypted_again).is_err());
    }

    #[test]
    fn multiple_messages_ordering() {
        let key = derive_session_key("token", &[1u8; 32], &[2u8; 32]);
        let mut encryptor = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let mut decryptor = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let msgs: Vec<&[u8]> = vec![b"one", b"two", b"three"];
        let encrypted: Vec<Vec<u8>> = msgs.iter().map(|m| encryptor.encrypt(m).unwrap()).collect();
        for (i, enc) in encrypted.iter().enumerate() {
            let dec = decryptor.decrypt(enc).unwrap();
            assert_eq!(&dec[..], msgs[i]);
        }
    }
}
