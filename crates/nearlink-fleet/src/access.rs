//! Host grants are selected by the authenticated device key, never by a request's peer name.

use crate::wire::{split_response, Envelope, Kind, NONCE_LEN};
use crate::{Backends, Executor, Policy, Response};
use rand::RngCore;
use std::collections::BTreeMap;

/// Converts a reviewed, hexadecimal Ed25519 public key to its wire representation.
pub fn parse_public_key(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("a device public key must contain exactly 64 hexadecimal characters".into());
    }
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(key)
}

/// Formats a public key for pairing. Private identity bytes must never use this output path.
pub fn public_key_hex(key: &[u8; 32]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One independent executor and retry cache per authorized controller.
///
/// The key passed to `handle` must come from the authenticated transport, not JSON supplied
/// by the caller. Replacing this object applies new grants to subsequent requests; an already
/// running command is not retroactively cancelled.
pub struct AuthorizedExecutor {
    controllers: BTreeMap<[u8; 32], Executor>,
}

impl AuthorizedExecutor {
    /// Builds all grants before opening a listener. Empty grants authorize no controllers.
    pub fn new(policies: &BTreeMap<String, Policy>) -> Result<Self, String> {
        let mut controllers = BTreeMap::new();
        for (text, policy) in policies {
            let key = parse_public_key(text)?;
            if controllers.contains_key(&key) {
                return Err("duplicate controller key (including different hex casing)".into());
            }
            controllers.insert(key, Executor::new(Backends::from_policy(policy)?));
        }
        Ok(Self { controllers })
    }

    /// Dispatches one packet using the key authenticated with that very packet.
    pub fn handle(&self, controller: &[u8; 32], datagram: &[u8]) -> Vec<Vec<u8>> {
        if let Some(executor) = self.controllers.get(controller) {
            return executor.handle(datagram);
        }
        let Ok(envelope) = Envelope::decode(datagram) else {
            return Vec::new();
        };
        if envelope.kind != Kind::Request {
            return Vec::new();
        }
        let Ok(body) = serde_json::to_vec(&Response::error(
            "unauthorized_peer",
            "this device key has no grant on the remote host",
        )) else {
            return Vec::new();
        };
        let mut nonce = [0; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        split_response(&envelope.request_id, &nonce, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::encode_request;

    fn response(packets: Vec<Vec<u8>>) -> Response {
        let bytes: Vec<u8> = packets
            .iter()
            .flat_map(|p| Envelope::decode(p).unwrap().body.to_vec())
            .collect();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn cached_answers_and_grants_never_cross_controller_keys() {
        let policies = BTreeMap::from([
            (
                public_key_hex(&[1; 32]),
                Policy::from_json_str(r#"{"sys":{}}"#).unwrap(),
            ),
            (public_key_hex(&[2; 32]), Policy::deny_all()),
        ]);
        let host = AuthorizedExecutor::new(&policies).unwrap();
        let request = encode_request(&[9; 16], br#"{"domain":"sys","op":"info"}"#).unwrap();
        assert!(response(host.handle(&[1; 32], &request)).ok);
        assert_eq!(
            response(host.handle(&[2; 32], &request))
                .error
                .unwrap()
                .code,
            "denied"
        );
        assert_eq!(
            response(host.handle(&[3; 32], &request))
                .error
                .unwrap()
                .code,
            "unauthorized_peer"
        );
    }

    #[test]
    fn keys_are_strict_and_cannot_alias_two_policies() {
        assert!(parse_public_key("device-name").is_err());
        assert!(parse_public_key(&"é".repeat(32)).is_err());
        let key = public_key_hex(&[171; 32]);
        let policies = BTreeMap::from([
            (key.clone(), Policy::deny_all()),
            (key.to_uppercase(), Policy::deny_all()),
        ]);
        assert!(AuthorizedExecutor::new(&policies).is_err());
        assert_eq!(parse_public_key(&key).unwrap(), [171; 32]);
    }
}
