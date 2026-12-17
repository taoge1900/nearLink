use nearlink_engine::{Identity, Link};
use nearlink_protocol::Message;
use std::{
    net::{SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant},
};

// Exercise the connect entry point used by NearDesk. Both ends and the loss
// fixture are loopback sockets. Only the selected first handshake packets drop.
fn round(drop_hello: bool, drop_answer: bool) {
    let socket = || UdpSocket::bind("127.0.0.1:0").unwrap();
    let caller = socket();
    let host = socket();
    let path = socket();
    let caller_addr = caller.local_addr().unwrap();
    let host_addr = host.local_addr().unwrap();
    let path_addr = path.local_addr().unwrap();
    path.set_read_timeout(Some(Duration::from_millis(15)))
        .unwrap();
    let client_id = Identity::generate();
    let server_id = Identity::generate();
    let client_pk = client_id.public_key();
    let server_pk = server_id.public_key();
    let budget = Duration::from_millis(1600);
    let receiver = thread::spawn(move || -> Result<(), String> {
        let link = Link::accept(host, &server_id, budget).map_err(|e| e.to_string())?;
        assert_eq!(link.peer_identity(), client_pk);
        let data = link.recv(budget).map_err(|e| e.to_string())?;
        if data.as_deref() != Some(b"request") {
            return Err("no authenticated request arrived".into());
        }
        link.send(b"reply").map_err(|e| e.to_string())
    });
    let sender = thread::spawn(move || -> Result<(), String> {
        let link = Link::connect_with_cadence(
            caller,
            path_addr,
            &client_id,
            budget,
            Duration::from_millis(60),
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(link.peer_identity(), server_pk);
        link.send(b"request").map_err(|e| e.to_string())?;
        let reply = link.recv(budget).map_err(|e| e.to_string())?;
        if reply.as_deref() != Some(b"reply") {
            return Err("no authenticated reply arrived".into());
        }
        Ok(())
    });
    let mut hello = Vec::new();
    let mut answer = Vec::new();
    let mut datagram = [0u8; 2048];
    let started = Instant::now();
    while !(sender.is_finished() && receiver.is_finished()) && started.elapsed() < budget * 3 {
        let (n, from): (usize, SocketAddr) = match path.recv_from(&mut datagram) {
            Ok(packet) => packet,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue
            }
            Err(e) => panic!("loopback receive: {e}"),
        };
        let bytes = &datagram[..n];
        let to = if from == caller_addr {
            host_addr
        } else {
            assert_eq!(from, host_addr);
            caller_addr
        };
        match Message::decode(bytes).unwrap() {
            Message::Hello { .. } => {
                hello.push(bytes.to_vec());
                if drop_hello && hello.len() == 1 {
                    continue;
                }
            }
            Message::HelloAck { .. } => {
                answer.push(bytes.to_vec());
                if drop_answer && answer.len() == 1 {
                    continue;
                }
            }
            _ => {}
        }
        path.send_to(bytes, to).unwrap();
    }
    let client = sender.join().unwrap();
    let server = receiver.join().unwrap();
    eprintln!(
        "round-trip {:?}, Hello {}, HelloAck {}",
        started.elapsed(),
        hello.len(),
        answer.len()
    );
    assert!(
        client.is_ok() && server.is_ok(),
        "client={client:?} server={server:?}"
    );
    assert!(hello.len() > usize::from(drop_hello) && answer.len() > usize::from(drop_answer));
    assert!(hello.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(answer.windows(2).all(|pair| pair[0] == pair[1]));
}

#[test]
fn an_undisturbed_handshake_exchanges_encrypted_data() {
    round(false, false);
}

#[test]
fn losing_the_first_hello_recovers_on_the_same_connection() {
    round(true, false);
}

#[test]
fn losing_the_first_hello_ack_recovers_on_the_same_connection() {
    round(false, true);
}

#[test]
fn losing_both_first_handshake_messages_recovers() {
    round(true, true);
}

#[test]
fn abandoning_a_dial_releases_the_selected_port_during_either_phase() {
    use nearlink_engine::LinkError;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    for open_path in [false, true] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = peer.local_addr().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || {
            Link::connect_with_cadence_until(
                socket,
                target,
                &Identity::generate(),
                Duration::from_secs(5),
                Duration::from_millis(60),
                &|| worker_stop.load(Ordering::Acquire),
            )
        });
        let mut buffer = [0; 2048];
        let (n, from) = peer.recv_from(&mut buffer).unwrap();
        let Message::Punch { session } = Message::decode(&buffer[..n]).unwrap() else {
            panic!("expected a punch");
        };
        if open_path {
            peer.send_to(&Message::PunchAck { session }.encode(), from)
                .unwrap();
            let (n, _) = peer.recv_from(&mut buffer).unwrap();
            assert!(matches!(
                Message::decode(&buffer[..n]),
                Ok(Message::Hello { .. })
            ));
        }
        let start = Instant::now();
        stop.store(true, Ordering::Release);
        assert!(matches!(worker.join().unwrap(), Err(LinkError::Cancelled)));
        assert!(start.elapsed() < Duration::from_secs(1));
        UdpSocket::bind(local).expect("released the candidate port for the next dial");
    }
}
