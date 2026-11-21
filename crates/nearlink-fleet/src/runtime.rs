//! Authenticated wiring for embedding the fleet executor and Agent tools in a client.
//!
//! Configuration pairs public device keys ahead of time. Signalling supplies addresses; it
//! does not grant access. This module starts no service until the caller explicitly asks it to.

use crate::access::{parse_public_key, AuthorizedExecutor};
use crate::{CallError, Channel, Datagram, FleetHub, FleetLink, Policy, Request, Response};
use nearlink_sdk::{ConnectOptions, Connection, Identity, LinkState};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A remote device's signalling identifier and independently paired public key.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// The ID registered with the signalling service.
    pub peer_id: String,
    /// A reviewed Ed25519 public key, encoded as 64 hexadecimal characters.
    pub public_key: String,
}

/// Local controller settings. Loading these never contacts a remote machine.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    /// This controller's stable signalling ID.
    pub local_id: String,
    /// Existing private PKCS#8 identity; relative paths resolve beside the config file.
    pub identity_file: PathBuf,
    /// The existing signalling service; no relay is introduced.
    pub signaling_server: SocketAddr,
    /// Explicit names used by Agent tools, mapped to paired remote devices.
    pub peers: BTreeMap<String, PeerConfig>,
    /// Connection budget per peer, bounded to 60 seconds.
    #[serde(default = "connect_timeout")]
    pub connect_timeout_ms: u64,
}

/// Settings owned by the remote machine. An empty controller map grants nothing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    /// This host's stable signalling ID.
    pub local_id: String,
    /// Existing private PKCS#8 identity.
    pub identity_file: PathBuf,
    /// The existing signalling service.
    pub signaling_server: SocketAddr,
    /// Controller public keys mapped to independent capability policies.
    #[serde(default)]
    pub controllers: BTreeMap<String, Policy>,
    /// Optional UDP bind port; zero asks the OS for a free one.
    #[serde(default)]
    pub local_port: u16,
}

fn connect_timeout() -> u64 {
    10_000
}

fn identity(path: &Path) -> Result<Identity, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("identity {}: {e}", path.display()))?;
    Identity::from_pkcs8(&bytes).map_err(|e| format!("invalid identity {}: {e}", path.display()))
}

fn resolve_identity(config: &Path, identity: &mut PathBuf) {
    if identity.is_relative() {
        *identity = config
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&*identity);
    }
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
        Err("device IDs and peer names must contain 1..128 non-control characters".into())
    } else {
        Ok(())
    }
}

impl ControllerConfig {
    /// Loads configuration without resolving devices or starting network activity.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let mut config: Self =
            serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("controller config: {e}"))?;
        resolve_identity(path, &mut config.identity_file);
        Ok(config)
    }

    /// Builds lazily connected peers. The Agent's first tool call performs the connection.
    pub fn build(&self) -> Result<FleetHub, String> {
        validate_id(&self.local_id)?;
        if !(100..=60_000).contains(&self.connect_timeout_ms) {
            return Err("connect_timeout_ms must be between 100 and 60000".into());
        }
        let identity = identity(&self.identity_file)?;
        let mut hub = FleetHub::new(4);
        for (name, peer) in &self.peers {
            validate_id(name)?;
            validate_id(&peer.peer_id)?;
            hub.add_peer(
                name,
                Arc::new(RemotePeer {
                    local_id: self.local_id.clone(),
                    peer_id: peer.peer_id.clone(),
                    key: parse_public_key(&peer.public_key)?,
                    identity: identity.clone(),
                    server: self.signaling_server,
                    connect_timeout: Duration::from_millis(self.connect_timeout_ms),
                    channel: Mutex::new(None),
                }),
            );
        }
        Ok(hub)
    }
}

impl HostConfig {
    /// Loads host configuration; capability roots remain absolute paths on that host.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let mut config: Self =
            serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("host config: {e}"))?;
        resolve_identity(path, &mut config.identity_file);
        Ok(config)
    }

    /// Starts an authenticated listener after validating every grant and identity.
    pub fn listen(&self) -> Result<(Connection, AuthorizedExecutor), String> {
        self.listen_with_options(ConnectOptions::default())
    }

    /// Uses the embedding client's session lifetime policy. A reliable stream continuously
    /// services keep-alives and can safely enable listener re-arming; a diagnostic datagram
    /// caller that reads only during individual requests retains the SDK default.
    pub fn listen_with_options(
        &self,
        options: ConnectOptions,
    ) -> Result<(Connection, AuthorizedExecutor), String> {
        validate_id(&self.local_id)?;
        let host = AuthorizedExecutor::new(&self.controllers)?;
        let identity = identity(&self.identity_file)?;
        let connection = Connection::listen_by_id(
            self.local_id.as_str(),
            self.signaling_server,
            &identity,
            self.local_port,
            options,
        )
        .map_err(|e| e.to_string())?;
        Ok((connection, host))
    }
}

/// Receives authenticated requests until the embedding client requests shutdown.
///
/// Replies are pinned to the request's device key too: changing the peer during a slow command
/// cannot send its output to the replacement peer. Requests execute serially on this listener.
pub fn serve_host(
    connection: &Connection,
    host: &AuthorizedExecutor,
    stop: &AtomicBool,
) -> Result<(), String> {
    while !stop.load(Ordering::Relaxed) {
        match connection.recv_authenticated(Duration::from_millis(100)) {
            Ok(Some((peer, request))) => {
                for reply in host.handle(&peer, &request) {
                    match connection.send_to_identity(&peer, &reply) {
                        Ok(()) => {}
                        Err(
                            nearlink_sdk::Error::NotConnected
                            | nearlink_sdk::Error::IdentityMismatch,
                        ) => break,
                        Err(e) => return Err(e.to_string()),
                    }
                }
            }
            Ok(None) => {}
            Err(nearlink_sdk::Error::NotConnected) => std::thread::sleep(Duration::from_millis(30)),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

struct PinnedConnection {
    connection: Connection,
    key: [u8; 32],
}

impl Drop for PinnedConnection {
    fn drop(&mut self) {
        self.connection.stop();
    }
}

impl Datagram for PinnedConnection {
    fn send(&self, data: &[u8]) -> Result<(), String> {
        self.connection
            .send_to_identity(&self.key, data)
            .map_err(|e| e.to_string())
    }

    fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        match self
            .connection
            .recv_authenticated(timeout)
            .map_err(|e| e.to_string())?
        {
            Some((peer, data)) if peer == self.key => Ok(Some(data)),
            Some(_) => Err("remote device identity changed".into()),
            None => Ok(None),
        }
    }
}

struct RemotePeer {
    local_id: String,
    peer_id: String,
    key: [u8; 32],
    identity: Identity,
    server: SocketAddr,
    connect_timeout: Duration,
    channel: Mutex<Option<Channel<PinnedConnection>>>,
}

impl FleetLink for RemotePeer {
    fn call(&self, request: &Request, timeout: Duration) -> Result<Response, CallError> {
        let start = Instant::now();
        let mut channel = self
            .channel
            .lock()
            .map_err(|_| CallError::Link("peer lock poisoned".into()))?;
        if channel
            .as_ref()
            .is_some_and(|c| c.link().connection.state() == LinkState::Disconnected)
        {
            *channel = None;
        }
        if channel.is_none() {
            let budget = self
                .connect_timeout
                .min(timeout.saturating_sub(start.elapsed()));
            if budget.is_zero() {
                return Err(CallError::Timeout);
            }
            let options = ConnectOptions {
                direct_timeout: budget,
                ..Default::default()
            };
            let connection = Connection::connect_by_id(
                self.local_id.as_str(),
                self.peer_id.as_str(),
                self.server,
                &self.identity,
                0,
                options,
            )
            .map_err(|e| CallError::Link(e.to_string()))?;
            let link = PinnedConnection {
                connection,
                key: self.key,
            };
            let deadline = Instant::now() + budget;
            loop {
                match link.connection.state() {
                    LinkState::Direct => break,
                    LinkState::Disconnected => {
                        return Err(CallError::Link(
                            link.connection
                                .last_error()
                                .unwrap_or_else(|| "remote device disconnected".into()),
                        ))
                    }
                    _ if Instant::now() >= deadline => return Err(CallError::Timeout),
                    _ => std::thread::sleep(Duration::from_millis(20)),
                }
            }
            if link.connection.peer_identity() != Some(self.key) {
                return Err(CallError::Link(
                    "remote device key does not match the paired key".into(),
                ));
            }
            *channel = Some(Channel::new(link));
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(CallError::Timeout);
        }
        let result = channel
            .as_ref()
            .ok_or_else(|| CallError::Link("no channel".into()))?
            .call(request, remaining);
        if matches!(result, Err(CallError::Link(_))) {
            *channel = None;
        }
        result
    }
}
