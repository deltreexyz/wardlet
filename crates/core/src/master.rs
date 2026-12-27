//! The hybrid post-quantum age master identity.
//!
//! Files encrypt to its public recipient (`age1pq…`). The secret stays in
//! memory for one command. The bech32 string is the buffer that is locked and
//! cleared. If locking fails, the command says so once and does not print the
//! secret.

use std::fmt;
use std::io::{Read, Write};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

use age::pq::{Identity, Recipient};
use age::secrecy::{ExposeSecret, SecretString};
use age::{Decryptor, Encryptor};

use crate::Error;

pub struct Master {
    identity: Identity,
    secret: SecretString,
    locked: bool,
}

impl Master {
    pub fn generate() -> Self {
        let identity = Identity::generate();
        let secret = identity.to_string();
        Self::from_parts(identity, secret)
    }

    pub fn from_bech32(secret: &str) -> Result<Self, Error> {
        let identity = Identity::from_str(secret).map_err(|_| Error::CorruptRecovery)?;
        Ok(Self::from_parts(
            identity,
            SecretString::from(secret.to_owned()),
        ))
    }

    pub fn recipient(&self) -> String {
        self.identity.to_public().to_string()
    }

    pub(crate) fn expose_secret(&self) -> &str {
        self.secret.expose_secret()
    }

    pub(crate) fn identity(&self) -> &Identity {
        &self.identity
    }

    pub(crate) fn recipient_key(&self) -> Recipient {
        self.identity.to_public()
    }

    /// Encrypt `plaintext` to this master's public recipient.
    pub(crate) fn seal_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        seal_to_recipient(&self.recipient_key(), plaintext)
    }

    /// Decrypt bytes that were sealed to this master.
    pub(crate) fn open_bytes(&self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        open_with_identity(&self.identity, ciphertext)
    }

    fn from_parts(identity: Identity, secret: SecretString) -> Self {
        let locked = lock_secret(&secret);
        if !locked {
            note_mlock_failed();
        }
        Self {
            identity,
            secret,
            locked,
        }
    }
}

/// Parse a hybrid post-quantum recipient. Classical `age1…` keys are refused.
pub(crate) fn parse_recipient(text: &str) -> Result<Recipient, Error> {
    Recipient::from_str(text).map_err(|_| Error::InvalidConfig("recipient does not parse".into()))
}

pub(crate) fn seal_to_recipient(recipient: &Recipient, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let encryptor = Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))
        .map_err(|err| Error::Other(err.to_string()))?;
    let mut output = Vec::new();
    let mut writer = encryptor.wrap_output(&mut output).map_err(Error::io)?;
    writer.write_all(plaintext).map_err(Error::io)?;
    writer.finish().map_err(Error::io)?;
    Ok(output)
}

pub(crate) fn open_with_identity(identity: &Identity, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    let decryptor = Decryptor::new(ciphertext).map_err(|_| Error::CorruptRecovery)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| Error::WrongPassphrase)?;
    let mut plain = Vec::new();
    reader.read_to_end(&mut plain).map_err(Error::io)?;
    Ok(plain)
}

impl Drop for Master {
    fn drop(&mut self) {
        if self.locked {
            unlock_secret(&self.secret);
        }
    }
}

impl fmt::Debug for Master {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Master")
            .field("recipient", &self.recipient())
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
fn lock_secret(secret: &SecretString) -> bool {
    let bytes = secret.expose_secret().as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let rc = unsafe { libc::mlock(bytes.as_ptr().cast(), bytes.len()) };
    rc == 0
}

#[cfg(not(target_os = "linux"))]
fn lock_secret(_secret: &SecretString) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn unlock_secret(secret: &SecretString) {
    let bytes = secret.expose_secret().as_bytes();
    if bytes.is_empty() {
        return;
    }
    unsafe {
        let _ = libc::munlock(bytes.as_ptr().cast(), bytes.len());
    }
}

#[cfg(not(target_os = "linux"))]
fn unlock_secret(_secret: &SecretString) {}

fn note_mlock_failed() {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    eprintln!("wardlet: the master could not be kept out of swap");
}

#[cfg(test)]
mod tests {
    use super::Master;

    #[test]
    fn debug_output_omits_the_secret() {
        let master = Master::generate();
        let rendered = format!("{master:?}");
        assert!(rendered.contains(&master.recipient()));
        assert!(!rendered.contains("AGE-SECRET-KEY"));
        assert!(!rendered.contains(master.expose_secret()));
        assert!(master.recipient().starts_with("age1pq"));
        assert!(master.expose_secret().starts_with("AGE-SECRET-KEY-PQ-"));
    }

    #[test]
    fn parse_round_trip_keeps_the_recipient() {
        let master = Master::generate();
        let parsed = Master::from_bech32(master.expose_secret()).unwrap();
        assert_eq!(parsed.recipient(), master.recipient());
    }

    #[test]
    fn a_classical_identity_is_refused() {
        let err = Master::from_bech32(
            "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQPGK7LZ",
        )
        .unwrap_err();
        assert!(matches!(err, crate::Error::CorruptRecovery));
    }
}
