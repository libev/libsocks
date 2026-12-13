/*
 * Copyright 2026 Ada Morgan, John Regan and the libev-socks contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use bytes::BytesMut;
use libev::entities::channel::middleman::BufferedChannel;
use libev::events::GenericEvent;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::requests::sockactions::SocketAction;
use libev::{DefaultSocketManagerBuilder, ManagerBase, SocketManager};
use libev_socks::events::{ErrorEvent, ReadyEvent};
use libev_socks::handle::*;
use libev_socks::interactions::*;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

#[derive(Clone)]
struct App {
    events: Sender<String>,
}

type Channel = BufferedChannel<BytesMut, BytesMut>;

impl EventListener<BytesMut, BytesMut> for App {
    async fn on_generic_event(
        &mut self,
        channel: &mut Channel,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<ReadyEvent>() {
            let (version, authentication) = (event.version(), event.authentication());
            self.events
                .send(format!(
                    "connected {version} {authentication} {}",
                    event.destination()
                ))
                .ok();
        } else if let Some(event) = event.downcast_mut::<ErrorEvent>() {
            self.events
                .send(format!("failed {}", event.error().message()))
                .ok();
        } else {
            channel.on_generic_event(event);
        }
        Ok(())
    }
}

impl ListenerAdapter<BytesMut, BytesMut> for App {
    async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.events.send(String::from("ready")).ok();
        channel.send_message(BytesMut::from(&b"ping"[..])).await
    }

    async fn on_message_received(
        &mut self,
        channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        self.events
            .send(format!("data {}", String::from_utf8_lossy(&message)))
            .ok();
        channel.close();
        Ok(())
    }

    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.events.send(String::from("disconnect")).ok();
        channel.on_channel_disconnect();
        Ok(())
    }

    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

fn proxy(script: Vec<(Vec<u8>, Vec<u8>)>, echo: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        for (request, response) in script {
            let mut received = vec![0; request.len()];
            stream.read_exact(&mut received).unwrap();
            assert_eq!(received, request);
            stream.write_all(&response).unwrap();
        }
        if echo {
            let mut ping = [0; 4];
            stream.read_exact(&mut ping).unwrap();
            assert_eq!(&ping, b"ping");
            stream.write_all(b"pong").unwrap();
        }
        // Wait until the client has gone
        let _ = stream.read(&mut [0; 1]);
    });
    address
}

fn script(steps: &[(&[u8], &[u8])]) -> Vec<(Vec<u8>, Vec<u8>)> {
    steps
        .iter()
        .map(|(request, response)| (request.to_vec(), response.to_vec()))
        .collect()
}

fn connect<H>(handler: H, proxy: SocketAddr) -> Vec<String>
where
    H: ListenerAdapter<BytesMut, BytesMut> + Clone + Sync + 'static,
{
    connect_then(handler, proxy, |_| ())
}

fn connect_then<H>(handler: H, proxy: SocketAddr, then: impl FnOnce(&SocketManager)) -> Vec<String>
where
    H: ListenerAdapter<BytesMut, BytesMut> + Clone + Sync + 'static,
{
    let (events, receiver): (Sender<String>, Receiver<String>) = mpsc::channel();
    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener(handler)
        .add_event_listener(App { events })
        .build()
        .unwrap();
    manager.connect(proxy).unwrap();
    then(&manager);
    let mut seen = Vec::new();
    while let Ok(event) = receiver.recv_timeout(Duration::from_secs(5)) {
        let done = event == "disconnect";
        seen.push(event);
        if done {
            break;
        }
    }
    manager.shutdown();
    seen
}

const COMMAND: &[u8] = b"\x05\x01\x00\x03\x0bexample.com\x00\x50";
const COMMAND_SUCCESS: &[u8] = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00";

#[test]
fn socks5_without_authentication() {
    let proxy = proxy(
        script(&[(b"\x05\x01\x00", b"\x05\x00"), (COMMAND, COMMAND_SUCCESS)]),
        true,
    );
    let seen = connect(Socks5SendHandler::host("example.com", 80).unwrap(), proxy);
    // The app gets nothing before the server has connected to the destination, then the event, then `on_ready`
    assert_eq!(
        seen,
        [
            "connected socks5 none example.com:80",
            "ready",
            "data pong",
            "disconnect"
        ]
    );
}

#[test]
fn socks5_with_password() {
    let steps: &[(&[u8], &[u8])] = &[
        (b"\x05\x02\x00\x02", b"\x05\x02"),
        (b"\x01\x03ada\x02pw", b"\x01\x00"),
        (COMMAND, COMMAND_SUCCESS),
    ];
    let handler = Socks5SendHandler::host("example.com", 80)
        .unwrap()
        .set_password("ada", "pw")
        .unwrap();
    let seen = connect(handler, proxy(script(steps), true));
    assert_eq!(
        seen,
        [
            "connected socks5 password example.com:80",
            "ready",
            "data pong",
            "disconnect"
        ]
    );
}

#[test]
fn socks5_with_private_auth() {
    let steps: &[(&[u8], &[u8])] = &[
        (b"\x05\x02\x00\x80", b"\x05\x80"),
        (b"\x01\x03\x01\x02\x03", b"\x01\x00"),
        (COMMAND, COMMAND_SUCCESS),
    ];
    let handler = Socks5SendHandler::host("example.com", 80)
        .unwrap()
        .set_token(Authentication::Private(0x80), vec![1, 2, 3])
        .unwrap();
    let seen = connect(handler, proxy(script(steps), true));
    assert_eq!(
        seen,
        [
            "connected socks5 private example.com:80",
            "ready",
            "data pong",
            "disconnect"
        ]
    );
}

#[test]
fn socks5_with_an_address() {
    let command = b"\x05\x01\x00\x01\x0a\x00\x00\x01\x1f\x90";
    let proxy = proxy(
        script(&[(b"\x05\x01\x00", b"\x05\x00"), (command, COMMAND_SUCCESS)]),
        true,
    );
    let seen = connect(
        Socks5SendHandler::new(SocketAddr::from(([10, 0, 0, 1], 8080))),
        proxy,
    );
    assert_eq!(
        seen,
        [
            "connected socks5 none 10.0.0.1:8080",
            "ready",
            "data pong",
            "disconnect"
        ]
    );
}

#[test]
fn socks5_wrong_password() {
    let steps: &[(&[u8], &[u8])] = &[
        (b"\x05\x02\x00\x02", b"\x05\x02"),
        (b"\x01\x03ada\x03bad", b"\x01\xff"),
    ];
    let handler = Socks5SendHandler::host("example.com", 80)
        .unwrap()
        .set_password("ada", "bad")
        .unwrap();
    let seen = connect(handler, proxy(script(steps), false));
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[0].starts_with("failed socks5, password, 127.0.0.1:"),
        "{seen:?}"
    );
    assert!(
        seen[0].ends_with(" => example.com:80, status: FAILURE(255)"),
        "{seen:?}"
    );
    // The app never got on_ready, only the disconnect
    assert_eq!(seen[1], "disconnect");
}

#[test]
fn socks5_command_refused() {
    let refused = b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00";
    let proxy = proxy(
        script(&[(b"\x05\x01\x00", b"\x05\x00"), (COMMAND, refused)]),
        false,
    );
    let seen = connect(Socks5SendHandler::host("example.com", 80).unwrap(), proxy);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[0].ends_with(" => example.com:80, status: CONNECTION_REFUSED(5)"),
        "{seen:?}"
    );
    assert_eq!(seen[1], "disconnect");
}

#[test]
fn writes_before_the_handshake_is_done_are_kept() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.read_exact(&mut [0; 3]).unwrap();
        stream.write_all(b"\x05\x00").unwrap();
        stream.read_exact(&mut vec![0; COMMAND.len()]).unwrap();
        // The app writes while the server is still connecting to the destination
        thread::sleep(Duration::from_millis(300));
        stream.write_all(COMMAND_SUCCESS).unwrap();
        // What was written before comes first, then what the app writes once it is ready
        let mut data = [0; 9];
        stream.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"earlyping");
        stream.write_all(b"pong").unwrap();
        let _ = stream.read(&mut [0; 1]);
    });
    let early = |manager: &SocketManager| {
        let channel = loop {
            if let Some(channel) = manager.channel_cache().to_vec::<BytesMut, BytesMut>().pop() {
                break channel;
            }
            thread::sleep(Duration::from_millis(10));
        };
        channel
            .send_message(BytesMut::from(&b"early"[..]))
            .complete()
            .unwrap();
    };
    let seen = connect_then(
        Socks5SendHandler::host("example.com", 80).unwrap(),
        address,
        early,
    );
    assert_eq!(
        seen,
        [
            "connected socks5 none example.com:80",
            "ready",
            "data pong",
            "disconnect"
        ]
    );
}

#[test]
fn socks5_unexpected_auth_method() {
    let proxy = proxy(script(&[(b"\x05\x01\x00", b"\x05\xff")]), false);
    let seen = connect(Socks5SendHandler::host("example.com", 80).unwrap(), proxy);
    assert!(
        seen[0].ends_with(", unexpected authentication method: UNACCEPTED(255)"),
        "{seen:?}"
    );
    assert_eq!(seen[1], "disconnect");
}

#[test]
fn a_reply_that_is_not_socks() {
    let proxy = proxy(script(&[(b"\x05\x01\x00", b"\x04\x00")]), false);
    let seen = connect(Socks5SendHandler::host("example.com", 80).unwrap(), proxy);
    assert!(
        seen[0].contains(", failed to decode the response: protocol version 4 is not supported"),
        "{seen:?}"
    );
    assert_eq!(seen[1], "disconnect");
}

#[test]
fn timeout() {
    // The server reads the request and never answers it
    let proxy = proxy(script(&[(b"\x05\x01\x00", b"")]), false);
    let handler = Socks5SendHandler::host("example.com", 80)
        .unwrap()
        .set_timeout(Duration::from_millis(300));
    let seen = connect(handler, proxy);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].ends_with(" => example.com:80, timeout"), "{seen:?}");
    assert_eq!(seen[1], "disconnect");
}

#[test]
fn disconnected_before_the_handshake_is_done() {
    // The server closes the connection after it has read the request
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.read_exact(&mut [0; 3]).unwrap();
    });
    let seen = connect(Socks5SendHandler::host("example.com", 80).unwrap(), address);
    assert!(
        seen[0].ends_with(" => example.com:80, disconnected"),
        "{seen:?}"
    );
    assert_eq!(seen[1], "disconnect");
}

#[test]
fn socks4_with_an_address() {
    let request = b"\x04\x01\x00\x50\x7f\x00\x00\x01\x00";
    let proxy = proxy(
        script(&[(request, b"\x00\x5a\x00\x00\x00\x00\x00\x00")]),
        true,
    );
    let seen = connect(
        Socks4SendHandler::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80)),
        proxy,
    );
    assert_eq!(
        seen,
        [
            "connected socks4 none 127.0.0.1:80",
            "ready",
            "data pong",
            "disconnect"
        ]
    );
}

#[test]
fn socks4a_with_a_username() {
    let request = b"\x04\x01\x00\x50\x00\x00\x00\x01ada\x00example.com\x00";
    let proxy = proxy(
        script(&[(request, b"\x00\x5a\x00\x00\x00\x00\x00\x00")]),
        true,
    );
    let handler = Socks4SendHandler::host("example.com", 80)
        .unwrap()
        .set_username("ada")
        .unwrap();
    let seen = connect(handler, proxy);
    assert_eq!(
        seen,
        [
            "connected socks4 username example.com:80",
            "ready",
            "data pong",
            "disconnect"
        ]
    );
}

#[test]
fn socks4_rejected() {
    let request = b"\x04\x01\x00\x50\x7f\x00\x00\x01\x00";
    let proxy = proxy(
        script(&[(request, b"\x00\x5b\x00\x00\x00\x00\x00\x00")]),
        false,
    );
    let seen = connect(
        Socks4SendHandler::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80)),
        proxy,
    );
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[0].starts_with("failed socks4, none, 127.0.0.1:"),
        "{seen:?}"
    );
    assert!(
        seen[0].ends_with(" => 127.0.0.1:80, status: REJECTED_OR_FAILED(91)"),
        "{seen:?}"
    );
    assert_eq!(seen[1], "disconnect");
}

#[test]
fn socks4_identd_auth_failure() {
    let request = b"\x04\x01\x00\x50\x7f\x00\x00\x01ada\x00";
    let proxy = proxy(
        script(&[(request, b"\x00\x5d\x00\x00\x00\x00\x00\x00")]),
        false,
    );
    let handler = Socks4SendHandler::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80))
        .set_username("ada")
        .unwrap();
    let seen = connect(handler, proxy);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[0].starts_with("failed socks4, username, 127.0.0.1:"),
        "{seen:?}"
    );
    assert!(
        seen[0].ends_with(" => 127.0.0.1:80, status: IDENTD_AUTH_FAILURE(93)"),
        "{seen:?}"
    );
    assert_eq!(seen[1], "disconnect");
}

#[test]
fn socks4_timeout() {
    // The server reads the request and never answers it
    let request = b"\x04\x01\x00\x50\x7f\x00\x00\x01\x00";
    let proxy = proxy(script(&[(request, b"")]), false);
    let handler = Socks4SendHandler::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80))
        .set_timeout(Duration::from_millis(300));
    let seen = connect(handler, proxy);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].ends_with(" => 127.0.0.1:80, timeout"), "{seen:?}");
    assert_eq!(seen[1], "disconnect");
}
