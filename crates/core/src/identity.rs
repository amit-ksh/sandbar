//! Who a sandbox is, and the secrets that prove it.
//!
//! Tokens are derived, never stored: a token is an HMAC of the sandbox's id under the gateway's secret. So a gateway
//! that restarts knows every token again, the cluster's state holds none, and two sandboxes that share memory (a fork
//! and its source) still have different tokens because their ids differ.

use std::fmt;
use std::str::FromStr;

use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

const LENGTH: usize = 20;
const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// A sandbox's public id. It is one DNS label and has no hyphen, because it is read back out of
/// `PORT-ID.DOMAIN`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SandboxId(String);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("not a sandbox id")]
pub struct NotAnId;

impl SandboxId {
    #[must_use]
    pub fn random() -> Self {
        let mut rng = rand::rng();
        let mut id = String::with_capacity(LENGTH);
        id.push('i');
        for _ in 1..LENGTH {
            id.push(char::from(ALPHABET[rng.random_range(0..ALPHABET.len())]));
        }
        Self(id)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn of(bytes: &[u8]) -> Self {
        let letters = bytes.iter().take(LENGTH - 1).map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()]);
        Self(std::iter::once(b'i').chain(letters).map(char::from).collect())
    }
}

impl FromStr for SandboxId {
    type Err = NotAnId;

    fn from_str(text: &str) -> Result<Self, NotAnId> {
        let fits = text.len() == LENGTH && text.starts_with('i') && text.bytes().all(|byte| ALPHABET.contains(&byte));
        fits.then(|| Self(text.to_owned())).ok_or(NotAnId)
    }
}

impl fmt::Display for SandboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The gateway's secret, from which every sandbox's tokens come.
#[derive(Clone)]
pub struct Keyring(Vec<u8>);

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keyring(..)")
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("the secret has {0} bytes and needs at least 32")]
pub struct ShortSecret(usize);

impl Keyring {
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self, ShortSecret> {
        let secret = secret.into();
        if secret.len() < 32 {
            return Err(ShortSecret(secret.len()));
        }
        Ok(Self(secret))
    }

    fn mac(&self, purpose: &str, of: &str) -> [u8; 32] {
        // HMAC takes a key of any length, so this never fails; hashing the parts apart keeps a purpose and an id
        // from running into each other.
        let mut mac = match Hmac::<Sha256>::new_from_slice(&self.0) {
            Ok(mac) => mac,
            Err(_) => unreachable!("HMAC takes a key of any length"),
        };
        mac.update(purpose.as_bytes());
        mac.update(&[0]);
        mac.update(of.as_bytes());
        mac.finalize().into_bytes().into()
    }

    fn derive(&self, purpose: &str, id: &SandboxId) -> String {
        hex(&self.mac(purpose, id.as_str()))
    }

    /// The id of the sandbox a request with an idempotency key asks for. The same key names the same sandbox, so a
    /// request that is sent again finds what the first one made, even through a gateway that has restarted since, and
    /// nothing has to be kept of the request.
    #[must_use]
    pub fn id_for(&self, idempotency_key: &str) -> SandboxId {
        SandboxId::of(&self.mac("create", idempotency_key))
    }

    /// What lets a file be uploaded without the API key, until a time: E2B's SDK sends none with an upload.
    #[must_use]
    pub fn upload_signature(&self, files: &str, until: u64) -> String {
        hex(&self.mac("upload", &format!("{files}.{until}")))
    }

    /// What a caller shows envd, inside the sandbox.
    #[must_use]
    pub fn envd_token(&self, id: &SandboxId) -> String {
        self.derive("envd", id)
    }

    /// What a caller shows the gateway to reach a sandbox whose traffic is not public.
    #[must_use]
    pub fn traffic_token(&self, id: &SandboxId) -> String {
        self.derive("traffic", id)
    }
}

/// The id of the template of this name. It follows from the name, so it is known before there is a build.
#[must_use]
pub fn template_id(name: &str) -> String {
    SandboxId::of(&Sha256::digest(format!("template {name}"))).to_string()
}

/// A build's id, which E2B's clients read as a UUID.
#[must_use]
pub fn build_id() -> String {
    let mut bytes: [u8; 16] = rand::rng().random();
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let text = hex(&bytes);
    [&text[..8], &text[8..12], &text[12..16], &text[16..20], &text[20..]].join("-")
}

/// The hash by which envd knows its token, as E2B's `keys.HashAccessToken` writes it. This is all the cluster and the
/// metadata service ever hold of a token.
#[must_use]
pub fn token_hash(token: &str) -> String {
    hex(&Sha512::digest(token.as_bytes()))
}

/// What tells one request from another under the same idempotency key.
#[must_use]
pub fn fingerprint(request: &[u8]) -> String {
    hex(&Sha256::digest(request))
}

#[must_use]
pub fn same(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyring() -> Keyring {
        Keyring::new([7u8; 32]).unwrap()
    }

    #[test]
    fn an_id_is_read_back_and_is_one_dns_label() {
        for _ in 0..200 {
            let id = SandboxId::random();
            assert_eq!(id.as_str().parse::<SandboxId>().unwrap(), id);
            assert!(!id.as_str().contains(['-', '.', '_']));
        }
    }

    #[test]
    fn what_is_no_id_is_refused() {
        let long = "i".repeat(LENGTH + 1);
        let upper = format!("i{}", "A".repeat(LENGTH - 1));
        let hyphen = format!("i{}-", "a".repeat(LENGTH - 2));
        let other_start = "a".repeat(LENGTH);
        for text in ["", "i", &long, &upper, &hyphen, &other_start] {
            assert_eq!(text.parse::<SandboxId>(), Err(NotAnId), "{text}");
        }
    }

    #[test]
    fn a_token_is_the_same_after_a_restart_and_differs_by_sandbox_and_purpose() {
        let (one, other) = (SandboxId::random(), SandboxId::random());
        assert_eq!(keyring().envd_token(&one), keyring().envd_token(&one));
        assert_ne!(keyring().envd_token(&one), keyring().envd_token(&other));
        assert_ne!(keyring().envd_token(&one), keyring().traffic_token(&one));
        let rotated = Keyring::new([8u8; 32]).unwrap();
        assert_ne!(keyring().envd_token(&one), rotated.envd_token(&one));
    }

    #[test]
    fn an_idempotency_key_names_one_sandbox() {
        let id = keyring().id_for("order-7");
        assert_eq!(id, keyring().id_for("order-7"));
        assert_ne!(id, keyring().id_for("order-8"));
        assert_eq!(id.as_str().parse::<SandboxId>().unwrap(), id);
    }

    #[test]
    fn the_hash_is_sha512_in_hex_as_envd_computes_it() {
        // SHA-512 of "abc", from FIPS 180-2.
        assert!(token_hash("abc").starts_with("ddaf35a193617abacc417349ae204131"));
        assert_eq!(token_hash("abc").len(), 128);
    }

    #[test]
    fn a_short_secret_is_refused_and_a_keyring_never_prints_its_secret() {
        assert_eq!(Keyring::new([1u8; 31]).unwrap_err(), ShortSecret(31));
        assert_eq!(format!("{:?}", keyring()), "Keyring(..)");
    }
}
