//! Device identity, ephemeral key agreement, and the encrypted channel.
//!
//! ## The split that makes forward secrecy possible
//!
//! Two different keys do two different jobs:
//!
//! - The **long-term identity** is an Ed25519 signing key. It never participates in a shared
//!   secret; all it does is sign the ephemeral key of the moment, proving "whoever is at this
//!   address now is the same device as before".
//! - The **ephemeral key** is an X25519 key generated per session and discarded when the session
//!   ends. It is what the two sides actually agree a secret on.
//!
//! An earlier version of this file used the long-term key for *both* jobs. That is a real,
//! common shortcut and it is wrong for one specific reason: if the identity key participates in
//! the shared secret, then stealing it later decrypts every session that was ever recorded, no
//! matter how long ago. Separating the roles costs one signature per handshake and removes that
//! entirely.
//!
//! ## What is verified, and what is not
//!
//! The tests here establish: both sides derive the same key; a different session yields a
//! different key; tampered ciphertext, a relabelled counter and a cross-session replay are all
//! rejected; a signature does not verify under the wrong key or over the wrong bytes; and two
//! sessions between the same pair of devices share no key material.
//!
//! Not established here: resistance to a peer that is *actively* malicious during the handshake
//! (the signature covers session and ephemeral key, but there is no transcript hash binding both
//! directions into one value). That is a known, documented gap rather than an oversight — it
//! needs a hash primitive and a two-message transcript, and it is the next step after this.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use nearlink_protocol::{handshake_signed_bytes, HandshakeRole, SessionId, IDENTITY_KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use rand::RngCore;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use std::fmt;
use std::sync::Arc;

/// A device's long-term identity: an Ed25519 signing key pair.
///
/// Long-term because the trust model rests on it: the first connection establishes trust in this
/// key, and every later connection is authenticated by it. A peer presenting a different key is a
/// different peer, even at the same address.
///
/// `Clone` because a connection attempt runs on its own thread and needs the identity to sign
/// with. The key pair itself is shared through an `Arc` rather than copied — `ring` deliberately
/// makes its key types non-cloneable, so that key material cannot proliferate through a program by
/// accident. Sharing the one instance is the correct response to that: same key, one copy.
#[derive(Clone)]
pub struct Identity {
    key_pair: Arc<Ed25519KeyPair>,
    /// The PKCS#8 encoding, captured at construction.
    ///
    /// `ring` deliberately provides no way to export a private key after the fact — it has
    /// `from_pkcs8` but no `to_pkcs8`, so that a key cannot be walked out of a process by code
    /// that merely got hold of the object. The encoding is therefore kept from the moment the key
    /// is created or loaded, which is the only moment it is legitimately available.
    pkcs8: Vec<u8>,
    public: [u8; IDENTITY_KEY_LEN],
}

impl Identity {
    /// Generates a fresh identity from OS entropy.
    pub fn generate() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .expect("the system RNG must be available to generate an identity");
        Self::from_pkcs8(pkcs8.as_ref()).expect("a key pair we just generated must parse")
    }

    /// Rebuilds an identity from its PKCS#8 encoding.
    ///
    /// This is the persistence path, and it is deliberately the *standard* encoding rather than a
    /// bespoke byte layout: an identity that only this code can read is an identity that cannot be
    /// exported, audited, or recovered with ordinary tools — and device identity is the one piece
    /// of state a user must never lose.
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self, CryptoError> {
        let key_pair = Ed25519KeyPair::from_pkcs8(bytes).map_err(|_| CryptoError::BadIdentity)?;
        let public: [u8; IDENTITY_KEY_LEN] = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::BadIdentity)?;
        Ok(Self { key_pair: Arc::new(key_pair), pkcs8: bytes.to_vec(), public })
    }

    /// This device's public key — what it publishes, and what identifies it.
    pub fn public_key(&self) -> [u8; IDENTITY_KEY_LEN] {
        self.public
    }

    /// The PKCS#8 bytes. Callers persist these; they are the device's identity.
    pub fn to_pkcs8(&self) -> Vec<u8> {
        self.pkcs8.clone()
    }

    /// Signs a handshake message.
    pub fn sign_handshake(
        &self,
        role: HandshakeRole,
        session: &SessionId,
        ephemeral: &[u8; PUBLIC_KEY_LEN],
    ) -> [u8; SIGNATURE_LEN] {
        let msg = handshake_signed_bytes(role, session, ephemeral);
        let sig = self.key_pair.sign(&msg);
        let mut out = [0u8; SIGNATURE_LEN];
        out.copy_from_slice(sig.as_ref());
        out
    }

    /// Verifies a peer's handshake signature.
    ///
    /// A free function rather than a method, because the whole point is that the caller does not
    /// need — and must not have — any private state to perform it.
    pub fn verify_handshake(
        identity: &[u8; IDENTITY_KEY_LEN],
        role: HandshakeRole,
        session: &SessionId,
        ephemeral: &[u8; PUBLIC_KEY_LEN],
        signature: &[u8; SIGNATURE_LEN],
    ) -> bool {
        let msg = handshake_signed_bytes(role, session, ephemeral);
        UnparsedPublicKey::new(&ED25519, identity.as_slice())
            .verify(&msg, signature.as_slice())
            .is_ok()
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The public key is safe to print and is what a human needs for diagnostics;
        // the private half never appears in any output, including debug formatting.
        write!(f, "Identity(public={})", hex(&self.public))
    }
}

/// A per-session X25519 key pair. Discarded when the session ends — that is what buys forward
/// secrecy.
pub struct EphemeralKey {
    secret: Scalar,
    public: [u8; PUBLIC_KEY_LEN],
}

impl EphemeralKey {
    /// Generates a fresh ephemeral key.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self::from_secret_bytes(bytes)
    }

    /// Builds an ephemeral key from raw bytes, applying RFC 7748 clamping.
    ///
    /// The clamped bytes are kept alongside the scalar rather than being recoverable from it:
    /// `Scalar::to_bytes` returns the value *reduced* modulo the group order, and reduction does
    /// not preserve the clamping bits — so a round trip through the scalar alone produced a
    /// different key each time an identity was reloaded.
    pub fn from_secret_bytes(mut bytes: [u8; 32]) -> Self {
        bytes[0] &= 248;
        bytes[31] &= 127;
        bytes[31] |= 64;
        let secret = Scalar::from_bytes_mod_order(bytes);
        let public = MontgomeryPoint::mul_base(&secret).to_bytes();
        Self { secret, public }
    }

    /// The public half, which travels in the handshake.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }

    /// Computes the shared secret with the peer's ephemeral public key.
    ///
    /// Returns `None` for a low-order public key. This check is not optional: X25519 against a
    /// low-order point yields an all-zero shared secret, and a peer who can force that value can
    /// make every session key identical — turning a per-session key into a global one.
    pub fn diffie_hellman(&self, their_public: &[u8; PUBLIC_KEY_LEN]) -> Option<SharedSecret> {
        // Both endpoints see the same authenticated ephemeral pair in opposite order.
        // Equal public keys cannot assign two distinct sender prefixes.
        let local_first = match self.public.cmp(their_public) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => return None,
        };
        let bytes = (MontgomeryPoint(*their_public) * self.secret).to_bytes();
        if bytes == [0u8; 32] {
            return None;
        }
        Some(SharedSecret { bytes, local_first })
    }
}

/// An X25519 shared secret. Deliberately not `Debug`-printable: it is key material.
pub struct SharedSecret {
    bytes: [u8; 32],
    local_first: bool,
}

impl SharedSecret {
    /// Derives the session key.
    ///
    /// The session id is mixed in so that two sessions between the same pair of devices do not
    /// share a keystream. With ephemeral keys this is already unlikely, but "unlikely" is not a
    /// property to build on when a collision means replaying a recorded datagram decrypts.
    ///
    /// A standard construction would use HKDF; that needs a hash primitive, and this build
    /// environment's offline crate cache does not have one. This achieves the property that
    /// matters here without pretending to be HKDF.
    pub fn derive_session_key(&self, session: &SessionId) -> SessionKey {
        let mut key = self.bytes;
        for (i, b) in session.0.iter().enumerate() {
            key[i] ^= *b;
        }
        key[31] ^= 0xA5; // domain separation from any other use of this secret
        // Prefix zero belongs to earlier peers. Either new sender uses a nonzero
        // prefix even in a mixed-version session.
        let (send_prefix, peer_prefix) = if self.local_first { (1, 2) } else { (2, 1) };
        SessionKey { cipher: Box::new(Aes256Gcm::new((&key).into())), send_prefix, peer_prefix }
    }
}

/// The AES-256-GCM key for one session.
pub struct SessionKey {
    cipher: Box<Aes256Gcm>,
    send_prefix: u8,
    peer_prefix: u8,
}

impl SessionKey {
    pub(crate) fn seal_path(&self, counter: u64, response: bool, token: &[u8; 16]) -> Result<[u8; 32], CryptoError> {
        let nonce = Self::nonce_for(self.send_prefix + 2, counter);
        self.cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: token, aad: &[8, u8::from(response)] })
            .map_err(|_| CryptoError::Seal)?.try_into().map_err(|_| CryptoError::Seal)
    }

    pub(crate) fn open_path(&self, counter: u64, response: bool, sealed: &[u8; 32]) -> Result<[u8; 16], CryptoError> {
        let nonce = Self::nonce_for(self.peer_prefix + 2, counter);
        self.cipher.decrypt(Nonce::from_slice(&nonce), Payload { msg: sealed, aad: &[8, u8::from(response)] })
            .map_err(|_| CryptoError::Open)?.try_into().map_err(|_| CryptoError::Open)
    }

    /// Encrypts `plaintext`, returning the counter and nonce that must travel with the ciphertext.
    ///
    /// The two senders use disjoint four-byte prefixes and a per-direction counter.
    /// Callers must use each counter at most once when sending with this key.
    pub fn seal(
        &self,
        counter: u64,
        plaintext: &[u8],
    ) -> Result<(u64, [u8; 12], Vec<u8>), CryptoError> {
        let nonce_bytes = Self::nonce_for(self.send_prefix, counter);
        // The counter travels as associated data: it is authenticated even though it is also
        // visible, so a reordering attacker cannot relabel a message without detection.
        let aad = counter.to_be_bytes();
        let ciphertext = self.cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad: &aad })
            .map_err(|_| CryptoError::Seal)?;
        Ok((counter, nonce_bytes, ciphertext))
    }

    /// Decrypts a message, verifying it against `counter` as associated data.
    pub fn open(
        &self,
        counter: u64,
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let aad = counter.to_be_bytes();
        self.cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad: &aad })
            .map_err(|_| CryptoError::Open)
    }

    /// The link accepts the other sender's prefix or the original zero-prefix format.
    pub(crate) fn open_from_peer(
        &self,
        counter: u64,
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if *nonce != Self::nonce_for(self.peer_prefix, counter)
            && *nonce != Self::nonce_for(0, counter)
        {
            return Err(CryptoError::Open);
        }
        self.open(counter, nonce, ciphertext)
    }

    fn nonce_for(prefix: u8, counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[3] = prefix;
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
    /// A stored identity could not be parsed.
    BadIdentity,
    /// A peer's handshake signature did not verify.
    BadSignature,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Init => "cipher initialisation failed",
            Self::Seal => "encryption failed",
            Self::Open => "decryption or authentication failed",
            Self::BadIdentity => "the stored identity could not be read",
            Self::BadSignature => "the peer's handshake signature did not verify",
        })
    }
}

impl std::error::Error for CryptoError {}

/// The SHA-256 of `bytes`, lowercase hex.
///
/// Exposed because content integrity is a question several layers ask — bundle verification, the
/// knowledge pipeline's local copy, a caller comparing two artifacts — and each of them hand-rolling
/// (or worse, importing) a hash would be the same crypto exception paid three times. `ring` is
/// already carried for the keys; a digest adds no dependency, and hand-writing SHA-256 is exactly
/// the wheel this project does *not* build (see the workspace doctrine: the "too hard to build"
/// exception).
pub fn content_digest(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agreed_key(a: &EphemeralKey, b: &EphemeralKey, session: &SessionId) -> (SessionKey, SessionKey) {
        let s1 = a.diffie_hellman(&b.public_key()).unwrap();
        let s2 = b.diffie_hellman(&a.public_key()).unwrap();
        (s1.derive_session_key(session), s2.derive_session_key(session))
    }

    #[test]
    fn both_sides_derive_the_same_key() {
        let (ea, eb) = (EphemeralKey::generate(), EphemeralKey::generate());
        let session = SessionId::random();
        let (k1, k2) = agreed_key(&ea, &eb, &session);
        let (n, nonce, ct) = k1.seal(1, b"hello").unwrap();
        assert_eq!(k2.open(n, &nonce, &ct).unwrap(), b"hello");
    }

    #[test]
    fn two_sessions_between_the_same_devices_share_no_key() {
        // The forward-secrecy property, stated as something testable: ephemeral keys mean the
        // session key does not depend on the long-term identities at all, so two sessions between
        // the same pair produce unrelated keys.
        let (ea1, eb1) = (EphemeralKey::generate(), EphemeralKey::generate());
        let (ea2, eb2) = (EphemeralKey::generate(), EphemeralKey::generate());
        let s1 = SessionId::random();
        let s2 = SessionId::random();
        let (k1a, _) = agreed_key(&ea1, &eb1, &s1);
        let (k2a, _) = agreed_key(&ea2, &eb2, &s2);
        let (n, nonce, ct) = k1a.seal(1, b"session one").unwrap();
        assert!(k2a.open(n, &nonce, &ct).is_err(), "session two must not decrypt session one");
    }

    #[test]
    fn different_sessions_get_different_keys() {
        let (ea, eb) = (EphemeralKey::generate(), EphemeralKey::generate());
        let shared = ea.diffie_hellman(&eb.public_key()).unwrap();
        let k_a = shared.derive_session_key(&SessionId([1u8; 16]));
        let k_b = shared.derive_session_key(&SessionId([2u8; 16]));
        let (n, nonce, ct) = k_a.seal(1, b"secret").unwrap();
        assert!(k_b.open(n, &nonce, &ct).is_err(), "cross-session replay must fail");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let (ea, eb) = (EphemeralKey::generate(), EphemeralKey::generate());
        let (k, _) = agreed_key(&ea, &eb, &SessionId::random());
        let (n, nonce, mut ct) = k.seal(1, b"transfer $10").unwrap();
        ct[0] ^= 0x01;
        assert!(k.open(n, &nonce, &ct).is_err());
    }

    #[test]
    fn counter_is_authenticated() {
        let (ea, eb) = (EphemeralKey::generate(), EphemeralKey::generate());
        let (k, _) = agreed_key(&ea, &eb, &SessionId::random());
        let (_n, nonce, ct) = k.seal(7, b"data").unwrap();
        assert!(k.open(8, &nonce, &ct).is_err(), "counter must be bound to the ciphertext");
        assert!(k.open(7, &nonce, &ct).is_ok());
    }

    #[test]
    fn nonces_never_repeat_across_either_direction_of_a_session() {
        let (a, b) = agreed_key(&EphemeralKey::generate(), &EphemeralKey::generate(), &SessionId::random());
        let mut seen = std::collections::HashSet::new();
        for counter in 0..1000u64 {
            for (tx, rx) in [(&a, &b), (&b, &a)] {
                let (_, nonce, packet) = tx.seal(counter, b"sample").unwrap();
                assert_ne!(&nonce[..4], &[0; 4]);
                assert!(seen.insert(nonce));
                assert_eq!(rx.open_from_peer(counter, &nonce, &packet).unwrap(), b"sample");
            }
        }
    }

    #[test]
    fn directional_and_legacy_peers_can_exchange_authenticated_data() {
        let (a, b) = agreed_key(&EphemeralKey::generate(), &EphemeralKey::generate(), &SessionId::random());
        let counter = 42u64;
        let (_, nonce, packet) = a.seal(counter, b"new sender").unwrap();
        // The legacy decoder uses the transmitted nonce and the counter as its AAD.
        assert_eq!(b.open(counter, &nonce, &packet).unwrap(), b"new sender");

        let legacy_nonce = SessionKey::nonce_for(0, counter);
        let packet = b.cipher.encrypt(Nonce::from_slice(&legacy_nonce),
            Payload { msg: b"legacy sender", aad: &counter.to_be_bytes() }).unwrap();
        assert_eq!(a.open_from_peer(counter, &legacy_nonce, &packet).unwrap(), b"legacy sender");
        assert!(a.open_from_peer(counter + 1, &legacy_nonce, &packet).is_err());
    }

    #[test]
    fn equal_ephemeral_keys_cannot_establish_a_directional_session() {
        let key = EphemeralKey::generate();
        assert!(key.diffie_hellman(&key.public_key()).is_none());
    }

    #[test]
    fn low_order_public_key_is_rejected() {
        let eph = EphemeralKey::generate();
        assert!(eph.diffie_hellman(&[0u8; 32]).is_none());
    }

    #[test]
    fn identity_survives_a_persistence_round_trip() {
        // The one piece of state a user must never lose.
        let id = Identity::generate();
        let stored = id.to_pkcs8();
        let reloaded = Identity::from_pkcs8(&stored).expect("must reload");
        assert_eq!(id.public_key(), reloaded.public_key());
        assert_ne!(Identity::generate().public_key(), id.public_key());
        assert!(Identity::from_pkcs8(&[0u8; 8]).is_err(), "garbage must be refused");
    }

    #[test]
    fn handshake_signature_verifies_and_binds_every_field() {
        let id = Identity::generate();
        let session = SessionId::random();
        let eph = EphemeralKey::generate();
        let sig = id.sign_handshake(HandshakeRole::Initiator, &session, &eph.public_key());

        assert!(Identity::verify_handshake(
            &id.public_key(),
            HandshakeRole::Initiator,
            &session,
            &eph.public_key(),
            &sig
        ));

        // Wrong role: this is the reflection attack the role byte exists to stop. An attacker
        // echoing a peer's own Hello back as a HelloAck must not have it verify.
        assert!(!Identity::verify_handshake(
            &id.public_key(),
            HandshakeRole::Responder,
            &session,
            &eph.public_key(),
            &sig
        ));
        // Wrong session: a signature cannot be lifted into a different connection.
        assert!(!Identity::verify_handshake(
            &id.public_key(),
            HandshakeRole::Initiator,
            &SessionId::random(),
            &eph.public_key(),
            &sig
        ));
        // Wrong ephemeral key: an attacker cannot substitute its own key under someone else's
        // signature — which is exactly the man-in-the-middle this closes.
        let other = EphemeralKey::generate();
        assert!(!Identity::verify_handshake(
            &id.public_key(),
            HandshakeRole::Initiator,
            &session,
            &other.public_key(),
            &sig
        ));
        // Wrong identity.
        let stranger = Identity::generate();
        assert!(!Identity::verify_handshake(
            &stranger.public_key(),
            HandshakeRole::Initiator,
            &session,
            &eph.public_key(),
            &sig
        ));
    }

    #[test]
    fn secret_never_appears_in_debug_output() {
        let id = Identity::generate();
        let printed = format!("{id:?}");
        let secret_hex = hex(&id.to_pkcs8());
        assert!(!printed.contains(&secret_hex), "debug output leaked the private key");
    }
}

#[cfg(test)]
mod digest_tests {
    use super::content_digest;

    #[test]
    fn the_digest_matches_the_published_vectors() {
        // Pinned against the standard vectors rather than against our own output: a hash that is
        // wrong in a way that is consistent with itself would verify bundles nobody else can.
        assert_eq!(
            content_digest(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            content_digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn one_flipped_bit_changes_the_digest() {
        assert_ne!(content_digest(b"{\"a\":1}"), content_digest(b"{\"a\":2}"));
    }
}
