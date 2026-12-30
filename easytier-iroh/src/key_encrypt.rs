//! Passphrase-protected on-disk envelope for Ed25519 signing keys (`admin.key`).
//!
//! Uses Argon2id (OWASP defaults: 64 MiB, 3 iterations, 1 lane) to derive a
//! 32-byte key-encryption key (KEK) and XChaCha20-Poly1305 (192-bit random
//! nonce) with associated data binding the envelope format and public key so
//! tampered metadata or wrong passphrases fail closed.

use anyhow::{Context as _, anyhow, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit as _, XChaCha20Poly1305, XNonce,
    aead::{Aead as _, Payload},
};
use iroh::{EndpointId, SecretKey};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::hex;

/// Format tag written into encrypted key envelopes and bound in AEAD AAD.
pub const ENCRYPTED_KEY_FORMAT: &str = "irohnet-encrypted-key-v1";
const KDF_NAME: &str = "argon2id";
const HEADER_COMMENT: &str =
    "# irohnet encrypted Ed25519 signing key (Argon2id + XChaCha20-Poly1305)\n";

/// Minimum passphrase length for encrypting an admin signing key.
pub const MIN_KEY_PASSPHRASE_BYTES: usize = 12;

/// Default Argon2id parameters (64 MiB, 3 passes, 1 lane).
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

const MIN_M_COST_KIB: u32 = 8_192;
const MAX_M_COST_KIB: u32 = 524_288;
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 20;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 16;

const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 24;
const CIPHERTEXT_BYTES: usize = 32 + 16;

/// Parsed on-disk encrypted key envelope (metadata is public; secret stays sealed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedKeyEnvelope {
    pub format: String,
    pub kdf: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub pubkey: EndpointId,
    pub ciphertext_hex: String,
}

/// Returns `true` if `raw` looks like an encrypted irohnet key envelope rather
/// than a legacy 64-hex raw Ed25519 secret key.
pub fn is_encrypted_key_text(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with("# irohnet encrypted")
        || trimmed.contains("irohnet-encrypted-key-v1")
        || trimmed.starts_with("format")
}

/// Parses and validates an encrypted key envelope without decrypting it.
pub fn parse_encrypted_envelope(raw: &str) -> anyhow::Result<EncryptedKeyEnvelope> {
    let env: EncryptedKeyEnvelope =
        toml::from_str(raw).context("failed to parse encrypted key envelope")?;
    ensure!(
        env.format == ENCRYPTED_KEY_FORMAT,
        "unsupported encrypted key format {:?}",
        env.format
    );
    ensure!(env.kdf == KDF_NAME, "unsupported key KDF {:?}", env.kdf);
    validate_argon2_params(env.m_cost_kib, env.t_cost, env.p_cost)?;
    let _ = hex::decode_fixed::<SALT_BYTES>(&env.salt_hex)
        .context("invalid salt_hex in encrypted key")?;
    let _ = hex::decode_fixed::<NONCE_BYTES>(&env.nonce_hex)
        .context("invalid nonce_hex in encrypted key")?;
    let _ = hex::decode_fixed::<CIPHERTEXT_BYTES>(&env.ciphertext_hex)
        .context("invalid ciphertext_hex in encrypted key")?;
    Ok(env)
}

/// Encrypts `secret` under `passphrase` using the default OWASP Argon2id parameters.
pub fn encrypt_secret_key(secret: &SecretKey, passphrase: &str) -> anyhow::Result<String> {
    encrypt_secret_key_with_params(
        secret,
        passphrase,
        DEFAULT_ARGON2_M_COST_KIB,
        DEFAULT_ARGON2_T_COST,
        DEFAULT_ARGON2_P_COST,
    )
}

/// Encrypts `secret` with explicit validated Argon2id parameters.
pub fn encrypt_secret_key_with_params(
    secret: &SecretKey,
    passphrase: &str,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> anyhow::Result<String> {
    ensure!(
        passphrase.len() >= MIN_KEY_PASSPHRASE_BYTES,
        "passphrase must be at least {MIN_KEY_PASSPHRASE_BYTES} bytes long"
    );
    validate_argon2_params(m_cost_kib, t_cost, p_cost)?;

    let mut salt = [0u8; SALT_BYTES];
    let mut nonce_bytes = [0u8; NONCE_BYTES];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let kek = derive_kek(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
    let pubkey = secret.public();
    let aad = build_aad(&pubkey, m_cost_kib, t_cost, p_cost, &salt);
    let seed = Zeroizing::new(secret.to_bytes());

    let cipher = XChaCha20Poly1305::new_from_slice(&*kek)
        .map_err(|_| anyhow!("failed to initialize XChaCha20-Poly1305 cipher"))?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &*seed,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("failed to encrypt signing key"))?;
    ensure!(
        ciphertext.len() == CIPHERTEXT_BYTES,
        "unexpected encrypted key ciphertext length {}",
        ciphertext.len()
    );

    let env = EncryptedKeyEnvelope {
        format: ENCRYPTED_KEY_FORMAT.to_owned(),
        kdf: KDF_NAME.to_owned(),
        m_cost_kib,
        t_cost,
        p_cost,
        salt_hex: hex::encode(&salt),
        nonce_hex: hex::encode(&nonce_bytes),
        pubkey,
        ciphertext_hex: hex::encode(&ciphertext),
    };
    let body = toml::to_string_pretty(&env).context("failed to serialize encrypted key")?;
    Ok(format!("{HEADER_COMMENT}{body}"))
}

/// Decrypts an encrypted key envelope with `passphrase`, verifying both the
/// Poly1305 authentication tag (bound to format + pubkey) and key derivation.
pub fn decrypt_secret_key(raw: &str, passphrase: &str) -> anyhow::Result<SecretKey> {
    let env = parse_encrypted_envelope(raw)?;
    ensure!(!passphrase.is_empty(), "passphrase must not be empty");
    let salt = hex::decode_fixed::<SALT_BYTES>(&env.salt_hex)
        .context("invalid salt_hex in encrypted key")?;
    let nonce_bytes = hex::decode_fixed::<NONCE_BYTES>(&env.nonce_hex)
        .context("invalid nonce_hex in encrypted key")?;
    let ciphertext = hex::decode_fixed::<CIPHERTEXT_BYTES>(&env.ciphertext_hex)
        .context("invalid ciphertext_hex in encrypted key")?;

    let kek = derive_kek(passphrase, &salt, env.m_cost_kib, env.t_cost, env.p_cost)?;
    let aad = build_aad(&env.pubkey, env.m_cost_kib, env.t_cost, env.p_cost, &salt);
    let cipher = XChaCha20Poly1305::new_from_slice(&*kek)
        .map_err(|_| anyhow!("failed to initialize XChaCha20-Poly1305 cipher"))?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                anyhow!("failed to decrypt admin key (wrong passphrase or corrupted file)")
            })?,
    );
    ensure!(
        plaintext.len() == 32,
        "decrypted signing key has unexpected length {}",
        plaintext.len()
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&plaintext);
    let secret = SecretKey::from_bytes(&seed);
    if secret.public() != env.pubkey {
        bail!("decrypted key public key does not match envelope pubkey");
    }
    Ok(secret)
}

fn validate_argon2_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> anyhow::Result<()> {
    ensure!(
        (MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost_kib),
        "argon2 m_cost_kib {m_cost_kib} outside safe range {MIN_M_COST_KIB}..={MAX_M_COST_KIB}"
    );
    ensure!(
        (MIN_T_COST..=MAX_T_COST).contains(&t_cost),
        "argon2 t_cost {t_cost} outside safe range {MIN_T_COST}..={MAX_T_COST}"
    );
    ensure!(
        (MIN_P_COST..=MAX_P_COST).contains(&p_cost),
        "argon2 p_cost {p_cost} outside safe range {MIN_P_COST}..={MAX_P_COST}"
    );
    Ok(())
}

fn derive_kek(
    passphrase: &str,
    salt: &[u8; SALT_BYTES],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|err| anyhow!("invalid Argon2id parameters: {err}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut kek[..])
        .map_err(|err| anyhow!("Argon2id key derivation failed: {err}"))?;
    Ok(kek)
}

fn build_aad(
    pubkey: &EndpointId,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: &[u8; SALT_BYTES],
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(ENCRYPTED_KEY_FORMAT.len() + KDF_NAME.len() + 2 + 12 + SALT_BYTES + 32);
    aad.extend_from_slice(ENCRYPTED_KEY_FORMAT.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(KDF_NAME.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(&m_cost_kib.to_be_bytes());
    aad.extend_from_slice(&t_cost.to_be_bytes());
    aad.extend_from_slice(&p_cost.to_be_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(pubkey.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_encrypt_and_decrypt_and_reject_tampering() {
        let secret = SecretKey::generate();
        let pass = "correct-horse-battery-staple";
        // Use fast minimum memory cost in unit tests to keep suite snappy.
        let encoded = encrypt_secret_key_with_params(&secret, pass, MIN_M_COST_KIB, 1, 1).unwrap();
        assert!(is_encrypted_key_text(&encoded));
        assert!(!is_encrypted_key_text(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        ));

        let env = parse_encrypted_envelope(&encoded).unwrap();
        assert_eq!(env.pubkey, secret.public());

        let recovered = decrypt_secret_key(&encoded, pass).unwrap();
        assert_eq!(recovered.to_bytes(), secret.to_bytes());

        // Wrong passphrase must fail closed.
        assert!(decrypt_secret_key(&encoded, "wrong-passphrase-1234").is_err());

        // Tampered pubkey (AAD mismatch) must fail closed.
        let other_pub = SecretKey::generate().public();
        let tampered_pub = encoded.replace(&secret.public().to_string(), &other_pub.to_string());
        assert!(decrypt_secret_key(&tampered_pub, pass).is_err());

        // Short passphrase must be rejected.
        assert!(encrypt_secret_key_with_params(&secret, "short", MIN_M_COST_KIB, 1, 1).is_err());

        // Out-of-bounds Argon2 memory parameter must be rejected before allocation.
        let huge_mem = encoded.replace(
            &format!("m_cost_kib = {MIN_M_COST_KIB}"),
            "m_cost_kib = 99999999",
        );
        assert!(parse_encrypted_envelope(&huge_mem).is_err());
    }
}
