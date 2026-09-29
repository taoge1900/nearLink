//! The introduction service, as a capability that can be mounted — or not.
//!
//! ## Why a service and not a direct call
//!
//! [`nearlink_signaling`] is a library the SDK could call straight, and did. But "how do two peers
//! find each other" is exactly the kind of thing a deployment disagrees about: someone runs their own
//! rendezvous, someone has none and wants **LAN-only** operation (explicit addresses, no third party
//! at all), and a test wants a stub instead of a socket. Called directly, every one of those is a
//! rebuild; mounted, each is a composition line.
//!
//! ## The shape
//!
//! [`Signalling`] is the *interface* and lives here, in the SDK, next to the connection paths that
//! use it. The built-in implementation (over `nearlink_signaling`) is provided by
//! [`SignallingPlugin`], which the runtime mounts; a composition that does not mount it leaves
//! [`SIGNALLING`] unprovided, and then:
//!
//! - `Connection::connect` — addresses handed in explicitly — **keeps working**. That is the honest
//!   reading of a machine with no introduction service: two peers that already know where each other
//!   are still connect, and nothing else does.
//! - `Connection::connect_by_id` — "find this id" — fails with [`Error::Composition`], because the
//!   question it asks is unanswerable without the service. It does not fall back to anything: a
//!   silent fallback to some other lookup would be a different product than the one composed.
//!
//! ## What the interface deliberately does not expose
//!
//! No "list peers", no "who is online", no browsing. The engine's whole privacy story rests on the
//! introduction service being a **directory**: it answers "where is this id" and nothing else. An
//! interface with more surface would be an invitation to build a feature on it that the service
//! cannot honestly support.

use nearlink_context::{Key, Plugin};
use std::net::SocketAddr;
use std::sync::Arc;

/// The introduction service.
pub const SIGNALLING: Key<Arc<dyn Signalling>> = Key::new("signalling");

/// What the connection paths need from an introduction service.
///
/// Two operations, both about one peer and both one-shot: publish where I can be reached, and ask
/// where somebody else can be. Anything a caller might want to *observe* is deliberately absent —
/// see the module note.
pub trait Signalling: Send + Sync {
    /// Publishes where this machine can be reached, and returns where the peer can be.
    ///
    /// One call rather than two, because both happen on every lookup and the pair is what the
    /// service's registry is keyed by: a caller that registered but never looked up would keep a
    /// registration alive for nothing, and one that looked up without registering would be
    /// unfindable by the peer it is about to punch at.
    fn resolve(
        &self,
        server: SocketAddr,
        registration: Registration,
        peer_id: &str,
    ) -> Result<Peer, ResolveError>;
}

/// What this machine publishes about itself.
#[derive(Debug, Clone)]
pub struct Registration {
    /// This machine's id, as the service will know it.
    pub local_id: String,
    /// The public half of this machine's identity key, so the peer can pin what answered.
    pub public_key: Vec<u8>,
    /// Where this machine can be reached, as it wants to be found.
    pub candidates: Vec<SocketAddr>,
}

/// What the service says about the peer.
#[derive(Debug, Clone)]
pub struct Peer {
    /// Where the peer can be reached.
    pub candidates: Vec<SocketAddr>,
    /// The identity the *service* says that peer holds.
    ///
    /// Returned so the caller can pin it: the service can lie about where a peer is, but not about
    /// who it is — the signature that has to match this key is one the service does not hold. That
    /// asymmetry is what makes a compromised directory survivable, and it is why the identity is
    /// part of this interface rather than something the caller looks up separately.
    pub expected_identity: [u8; 32],
}

/// Why a lookup did not produce an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// The service could not be reached, or refused the request.
    Service(String),
    /// The peer is not registered. Distinct from [`ResolveError::Service`] because it is a normal
    /// answer the user can act on ("that machine is not online"), not a fault.
    PeerOffline,
    /// The peer published nothing to punch toward.
    NoCandidates,
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Service(detail) => write!(f, "the signalling service failed: {detail}"),
            Self::PeerOffline => write!(f, "that peer is not currently online"),
            Self::NoCandidates => write!(f, "the peer published no address to reach it at"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// Provides the introduction service, backed by `nearlink_signaling`.
///
/// A plugin like any other: a composition that omits it composes a machine with no introduction
/// service, which is a legitimate configuration (LAN-only) rather than a broken one.
pub struct SignallingPlugin;

impl Plugin for SignallingPlugin {
    fn name(&self) -> &str {
        "signalling"
    }

    fn apply(&self, ctx: &nearlink_context::Context) -> Result<(), String> {
        let service: Arc<dyn Signalling> = Arc::new(RendezvousClient::default());
        ctx.provide(SIGNALLING, service).map_err(|e| format!("{e:?}"))?;
        Ok(())
    }
}

/// The built-in implementation: one connection per call, over `nearlink_signaling`.
#[derive(Default)]
struct RendezvousClient;

impl Signalling for RendezvousClient {
    fn resolve(
        &self,
        server: SocketAddr,
        registration: Registration,
        peer_id: &str,
    ) -> Result<Peer, ResolveError> {
        let wire = nearlink_signaling::Registration {
            peer_id: registration.local_id,
            identity: registration.public_key,
            candidates: registration.candidates,
        };
        // The timeout comes from this machine's parameters, read here rather than threaded through
        // the caller: the interface stays two operations wide, and the tuning stays where tuning
        // lives.
        let timeout = crate::local_strategy_params().request_timeout();
        let mut client = nearlink_signaling::Client::connect_with_timeout(server, timeout)
            .map_err(|e| ResolveError::Service(e.to_string()))?;
        client
            .register(&wire)
            .map_err(|e| ResolveError::Service(e.to_string()))?;

        let their = match client.lookup(peer_id).map_err(|e| ResolveError::Service(e.to_string()))? {
            nearlink_signaling::Response::Peer { registration } => registration,
            nearlink_signaling::Response::NotFound => return Err(ResolveError::PeerOffline),
            nearlink_signaling::Response::Error { message } => {
                return Err(ResolveError::Service(message))
            }
            other => {
                return Err(ResolveError::Service(format!("unexpected response: {other:?}")))
            }
        };
        if their.candidates.is_empty() {
            return Err(ResolveError::NoCandidates);
        }
        let expected_identity: [u8; 32] = their
            .identity
            .as_slice()
            .try_into()
            .map_err(|_| ResolveError::Service("the service returned a malformed identity".into()))?;
        Ok(Peer { candidates: their.candidates, expected_identity })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nearlink_context::{Context, PluginState};

    /// A stub that answers with one address and one identity.
    struct Stub;

    impl Signalling for Stub {
        fn resolve(
            &self,
            _server: SocketAddr,
            _registration: Registration,
            peer_id: &str,
        ) -> Result<Peer, ResolveError> {
            if peer_id == "offline" {
                return Err(ResolveError::PeerOffline);
            }
            Ok(Peer {
                candidates: vec!["127.0.0.1:21118".parse().unwrap()],
                expected_identity: [7u8; 32],
            })
        }
    }

    #[test]
    fn the_built_in_service_is_provided_by_its_plugin() {
        let ctx = Context::new();
        let mounted = ctx.mount(Box::new(SignallingPlugin));
        assert_eq!(mounted.state(), PluginState::Active);
        assert!(ctx.has(SIGNALLING.name()), "the plugin provided the service");
    }

    #[test]
    fn a_hostile_stub_can_replace_the_directories_answers_but_not_the_identity_rule() {
        // The seam exists so a test — or a deployment with its own rendezvous — can supply its own
        // answers. What it must *not* be able to do is weaken the identity pin: that lives in the
        // caller (`establish_on` compares what answered against `expected_identity`), and this test
        // documents that the interface hands the pinned key out as data rather than deciding.
        let ctx = Context::new();
        ctx.provide(SIGNALLING, Arc::new(Stub) as Arc<dyn Signalling>).expect("first");
        let service = ctx.require(SIGNALLING).expect("provided");

        let peer = service
            .resolve(
                "127.0.0.1:1".parse().unwrap(),
                Registration {
                    local_id: "me".into(),
                    public_key: vec![1; 32],
                    candidates: vec![],
                },
                "peer",
            )
            .expect("the stub answers");
        assert_eq!(peer.expected_identity, [7u8; 32], "the identity travels as data");

        let offline = service
                .resolve(
                    "127.0.0.1:1".parse().unwrap(),
                    Registration { local_id: "me".into(), public_key: vec![], candidates: vec![] },
                    "offline",
                )
                .expect_err("offline is an answer, not a peer");
        assert_eq!(
            offline,
            ResolveError::PeerOffline,
            "and 'that peer is offline' is a distinguishable answer, not a generic failure"
        );
    }

    #[test]
    fn an_unmounted_service_leaves_the_lookup_unanswerable_rather_than_guessing() {
        // The LAN-only composition: no service, so `connect_by_id` cannot work — and must say so
        // instead of falling back to something the composition did not ask for.
        let ctx = Context::new();
        assert!(ctx.get(SIGNALLING).is_none());
        // Matched rather than unwrapped: the Ok side is a trait object, and requiring Debug of an
        // arbitrary implementation just to write an assertion in a test is not a trade worth making
        // in the interface.
        match ctx.require(SIGNALLING) {
            Ok(_) => panic!("nothing provides the service, so nothing can be handed back"),
            Err(missing) => assert_eq!(missing.key, SIGNALLING.name()),
        }
    }
}
