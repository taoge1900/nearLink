use super::{Link, Message};
use std::{net::SocketAddr, sync::{atomic::{AtomicU64, Ordering}, Mutex}, time::{Duration, Instant}};

struct Challenge {
    address: SocketAddr,
    token: [u8; 16],
    sent: Instant,
}

#[derive(Default)]
pub(super) struct Migration {
    challenge: Mutex<Option<Challenge>>,
    sent: AtomicU64,
    last_control: Mutex<Option<u64>>,
}

impl Link {
    /// Only fresh application data passing the existing replay window may nominate an address.
    pub(super) fn check_path(&self, address: SocketAddr) {
        if self.peer_addr() == address { return; }
        let token = {
            let mut current = self.migration.challenge.lock().unwrap();
            if current.as_ref().is_some_and(|c| c.sent.elapsed() < Duration::from_millis(250)) { return; }
            let token = rand::random();
            *current = Some(Challenge { address, token, sent: Instant::now() });
            token
        };
        self.send_path(address, false, &token);
    }

    fn send_path(&self, address: SocketAddr, response: bool, token: &[u8; 16]) {
        let counter = self.migration.sent.fetch_add(1, Ordering::Relaxed);
        if let Ok(sealed) = self.key.seal_path(counter, response, token) {
            let msg = Message::PathCheck { session: self.session, response, counter, sealed };
            let _ = self.socket.send_to(&msg.encode(), address);
        }
    }

    pub(super) fn receive_path(&self, msg: &Message, from: SocketAddr) -> bool {
        let Message::PathCheck { session, response, counter, sealed } = msg else { return false; };
        if *session != self.session { return true; }
        let Ok(token) = self.key.open_path(*counter, *response, sealed) else { return true; };
        {
            let mut last = self.migration.last_control.lock().unwrap();
            if last.is_some_and(|value| value >= *counter) { return true; }
            *last = Some(*counter);
        }
        if *response {
            let mut pending = self.migration.challenge.lock().unwrap();
            if pending.as_ref().is_some_and(|c| c.address == from && c.token == token &&
                c.sent.elapsed() < Duration::from_secs(3)) {
                *self.peer.write().unwrap() = from;
                *pending = None;
                self.note_rx();
            }
        } else {
            self.send_path(from, true, &token);
        }
        true
    }
}
