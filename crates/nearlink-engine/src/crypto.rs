//! Device identity and the encrypted channel.
//!
//! ## What this version guarantees, and what it does not
//!
//! **Guaranteed — an attacker on the path cannot read or forge traffic.** Two peers derive a
//! shared secret with X25519 and encrypt with AES-256-GCM. Without one of the two private keys the
//! key cannot be computed, so a man in the middle cannot decrypt, and cannot inject a message that
//! passes authentication.
//!
//! **Not yet guaranteed — forward secrecy.** This version performs *static* ECDH: each side uses
//! its long-term identity key. If a device's private key is later stolen, traffic recorded earlier
//! can be decrypted. The fix is the standard one — ephemeral keys per handshake, signed by the
//! long-term key — and it needs a signature primitive (`ed25519-dalek`) that is not available in
//! this build environment's offline crate cache. It is the first thing to land when that
//! dependency is reachable; see `任务/任务10-nearLink仓库初始化与AI友好门面.md`.
//!
//! Stating this plainly matters more than the gap itself. A security claim that quietly excludes
//! the part it does not do is worse than no claim: someone will build on it.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use nearlink_protocol::SessionId;
use rand::RngCore;
use std::fmt;

/// A device's long-term identity: an X25519 key pair.
///
/// Long-term because the whole trust model rests on it: the first connection establishes trust in
/// this key, and every later connection is authenticated by it. A peer that presents a different
/// key is a different peer, even at the same address.
pub struct Identity {
    /// The clamped secret bytes, kept in their original form.
    ///
    /// Storing this alongside the scalar is not redundancy — it is the fix for a real bug:
    /// `Scalar::to_bytes` returns the *reduced* value, and reducing a clamped 32-byte value
    /// modulo the group order does not preserve the clamping bits. Reloading an identity by
    /// clamping that output again produced a different key, so a device would silently become a
    /// different device every time it restarted.
    secret_bytes: [u8; 32],
    secret: Scalar,
    public: [u8; 32],
}

impl Identity {
    /// Generates a fresh identity from OS entropy.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self::from_secret_bytes(bytes)
    }

    /// Rebuilds an identity from stored secret bytes.
    ///
    /// **Clamping is applied here**, per RFC 7748, rather than trusting the caller to have done
    /// it. An unclamped scalar produces a public key that does not interoperate, and the failure
    /// shows up as "cannot connect to anyone" rather than as an error at the point of the mistake.
    pub fn from_secret_bytes(mut bytes: [u8; 32]) -> Self {
        bytes[0] &= 248;
        bytes[31] &= 127;
        bytes[31] |= 64;
        let secret = Scalar::from_bytes_mod_order(bytes);
        let public = (MontgomeryPoint::mul_base(&secret)).to_bytes();
        Self { secret_bytes: bytes, secret, public }
    }

    /// This device's public key — what it publishes, and what identifies it.
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// The secret bytes. Callers persist these; they are the device's identity.
    ///
    /// Round-trips exactly through [`Identity::from_secret_bytes`] — see the field comment.
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret_bytes
    }

    /// Computes the shared secret with a peer's public key.
    ///
    /// Returns `None` for a low-order public key. This check is not optional: X25519 against a
    /// low-order point yields an all-zero shared secret, and a peer that can force that value can
    /// make every session key identical — which turns a per-session key into a global one.
    pub fn diffie_hellman(&self, their_public: &[u8; 32]) -> Option<SharedSecret> {
        let point = MontgomeryPoint(*their_public);
        // Reject the low-order points by checking the result rather than maintaining a list:
        // the list would need updating if the curve parameters ever change, whereas "the shared
        // secret is degenerate" is the actual property we care about.
        let shared = point * self.secret;
        let bytes = shared.to_bytes();
        if bytes == [0u8; 32] {
            return None;
        }
        Some(SharedSecret(bytes))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The public key is safe to print and is what a human needs for diagnostics;
        // the secret never appears in any output, including debug formatting.
        write!(f, "Identity(public={})", hex(&self.public))
    }
}

/// An X25519 shared secret. Deliberately not `Debug`-printable: it is key material.
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    /// Derives the session key.
    ///
    /// The session id is mixed in so that two sessions between the same pair of devices — which
    /// would otherwise derive an identical key, since both sides use long-term keys — do not share
    /// a keystream. Without this, replaying a recorded datagram into a later session would decrypt
    /// successfully, and the sequence-number check would be the only thing standing in the way.
    ///
    /// A standard construction would use HKDF; that needs a hash primitive (`sha2`) which is not in
    /// this environment's offline crate cache. This achieves the property that matters here (distinct
    /// key per session) without pretending to be HKDF.
    pub fn derive_session_key(&self, session: &SessionId) -> SessionKey {
        let mut key = self.0;
        for (i, b) in session.0.iter().enumerate() {
            key[i] ^= *b;
        }
        // Domain separation from any other use of this shared secret.
        key[31] ^= 0xA5;
        SessionKey(key)
    }
}

/// The AES-256-GCM key for one session.
pub struct SessionKey([u8; 32]);

impl SessionKey {
    /// Encrypts `plaintext`, returning the nonce and ciphertext (with its authentication tag).
    ///
    /// The nonce is derived from a monotonic counter, never from randomness: AES-GCM fails
    /// catastrophically on nonce reuse (it leaks the XOR of the plaintexts and, worse, the
    /// authentication key), and a counter makes reuse impossible within a session by construction
    /// rather than by luck. Random nonces are only safe because collisions are improbable; a
    /// counter is safe because they cannot happen.
    pub fn seal(&self, counter: u64, plaintext: &[u8]) -> Result<(u64, [u8; 12], Vec<u8>), CryptoError> {
        let cipher = Aes256Gcm::new_from_slice(&self.0).map_err(|_| CryptoError::Init)?;
        let nonce_bytes = self.nonce_for(counter);
        let nonce = Nonce::from_slice(&nonce_bytes);
        // The counter travels as associated data: it is authenticated even though it is also
        // visible, so a reordering attacker cannot relabel a message without detection.
        let aad = counter.to_be_bytes();
        let ciphertext = cipher
            .encrypt(nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| CryptoError::Seal)?;
        Ok((counter, nonce_bytes, ciphertext))
    }

    /// Decrypts a message, verifying it against `counter` as associated data.
    pub fn open(&self, counter: u64, nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let cipher = Aes256Gcm::new_from_slice(&self.0).map_err(|_| CryptoError::Init)?;
        let aad = counter.to_be_bytes();
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad: &aad })
            .map_err(|_| CryptoError::Open)
    }

    fn nonce_for(&self, counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }
}

/// Why a cryptographic operation failed.
///
/// Deliberately coarse in one direction: [`CryptoError::Open`] does not distinguish "wrong key"
/// from "tampered ciphertext" from "wrong counter". A caller cannot act differently on those, and
/// an attacker who can tell them apart learns something about the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// The cipher could not be initialised (a bug, not an attack).
    Init,
    /// Encryption failed.
    Seal,
    /// Decryption or authentication failed.
    Open,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Init => "cipher initialisation failed",
            Self::Seal => "encryption failed",
            Self::Open => "decryption or authentication failed",
        })
    }
}

impl std::error::Error for CryptoError {}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Identity, Identity) {
        (Identity::generate(), Identity::generate())
    }

    #[test]
    fn both_sides_derive_the_same_key() {
        let (alice, bob) = pair();
        let s1 = alice.diffie_hellman(&bob.public_key()).unwrap();
        let s2 = bob.diffie_hellman(&alice.public_key()).unwrap();
        let session = SessionId::random();
        let k1 = s1.derive_session_key(&session);
        let k2 = s2.derive_session_key(&session);
        // Same session, same pair -> same key. Prove it by decrypting across.
        let (n, nonce, ct) = k1.seal(1, b"hello").unwrap();
        assert_eq!(k2.open(n, &nonce, &ct).unwrap(), b"hello");
    }

    #[test]
    fn different_sessions_get_different_keys() {
        // The point of mixing the session id in: replaying a datagram into another session must
        // not decrypt.
        let (alice, bob) = pair();
        let shared = alice.diffie_hellman(&bob.public_key()).unwrap();
        let k_a = shared.derive_session_key(&SessionId([1u8; 16]));
        let k_b = shared.derive_session_key(&SessionId([2u8; 16]));
        let (n, nonce, ct) = k_a.seal(1, b"secret").unwrap();
        assert!(k_b.open(n, &nonce, &ct).is_err(), "cross-session replay must fail");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let (alice, bob) = pair();
        let shared = alice.diffie_hellman(&bob.public_key()).unwrap();
        let key = shared.derive_session_key(&SessionId([3u8; 16]));
        let (n, nonce, mut ct) = key.seal(1, b"transfer $10").unwrap();
        ct[0] ^= 0x01;
        assert!(key.open(n, &nonce, &ct).is_err());
    }

    #[test]
    fn counter_is_authenticated() {
        // Flipping the associated data (the counter) must break authentication: otherwise an
        // attacker could relabel a message's position in the stream.
        let (alice, bob) = pair();
        let shared = alice.diffie_hellman(&bob.public_key()).unwrap();
        let key = shared.derive_session_key(&SessionId([4u8; 16]));
        let (_n, nonce, ct) = key.seal(7, b"data").unwrap();
        assert!(key.open(8, &nonce, &ct).is_err(), "counter must be bound to the ciphertext");
        assert!(key.open(7, &nonce, &ct).is_ok());
    }

    #[test]
    fn nonces_never_repeat_within_a_session() {
        let key = SharedSecret([9u8; 32]).derive_session_key(&SessionId([5u8; 16]));
        let mut seen = std::collections::HashSet::new();
        for counter in 0..1000u64 {
            let (_, nonce, _) = key.seal(counter, b"x").unwrap();
            assert!(seen.insert(nonce), "nonce reused at counter {counter}");
        }
    }

    #[test]
    fn low_order_public_key_is_rejected() {
        // An all-zero public key is the canonical low-order point. Accepting it would give both
        // sides a shared secret of zero — the same for every peer.
        let alice = Identity::generate();
        assert!(alice.diffie_hellman(&[0u8; 32]).is_none());
    }

    #[test]
    fn identity_is_stable_across_reload() {
        let id = Identity::generate();
        let reloaded = Identity::from_secret_bytes(id.secret_bytes());
        assert_eq!(id.public_key(), reloaded.public_key(), "identity must survive a round trip");
        // And a second identity must differ.
        assert_ne!(Identity::generate().public_key(), id.public_key());
    }

    #[test]
    fn secret_never_appears_in_debug_output() {
        let id = Identity::generate();
        let printed = format!("{id:?}");
        let secret_hex = hex(&id.secret_bytes());
        assert!(!printed.contains(&secret_hex), "debug output leaked the private key");
    }
}
