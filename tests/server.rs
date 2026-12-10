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
use libev::{DefaultSocketManagerBuilder, SocketManager};
use libev_socks::events::{ErrorEvent, ReadyEvent};
use libev_socks::handle::*;
use libev_socks::interactions::*;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

fn start(server: SocksReceiveHandler) -> (SocketManager, SocketAddr) {
    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener(server)
        .build()
        .unwrap();
    let address = manager.bind("127.0.0.1:0").unwrap();
    (manager, address)
}

fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            thread::spawn(move || {
                let mut reader = stream.try_clone().unwrap();
                io::copy(&mut reader, &mut stream).ok();
            });
        }
    });
    address
}

fn closed() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn connect(proxy: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(proxy).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn exchange(stream: &mut TcpStream, request: &[u8], response: &[u8]) {
    stream.write_all(request).unwrap();
    let mut received = vec![0; response.len()];
    stream.read_exact(&mut received).unwrap();
    assert_eq!(received, response);
}

fn closed_by_peer(stream: &mut TcpStream) -> bool {
    matches!(stream.read(&mut [0; 1]), Ok(0))
}

fn socks5_connect(destination: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(destination) = destination else {
        unreachable!()
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&destination.ip().octets());
    request.extend_from_slice(&destination.port().to_be_bytes());
    request
}

// A success has BND.ADDR and BND.PORT, the address of the server's socket to the destination
fn bound(stream: &mut TcpStream) -> SocketAddr {
    let mut response = [0; 10];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(response[..4], [0x05, 0x00, 0x00, 0x01], "{response:?}");
    let bound = SocketAddr::from((
        [response[4], response[5], response[6], response[7]],
        u16::from_be_bytes([response[8], response[9]]),
    ));
    assert!(bound.ip().is_loopback() && bound.port() != 0, "{bound}");
    bound
}

fn connected(stream: &mut TcpStream, request: &[u8]) -> SocketAddr {
    stream.write_all(request).unwrap();
    bound(stream)
}

fn open_tunnel(stream: &mut TcpStream, destination: SocketAddr) {
    connected(stream, &socks5_connect(destination));
}

fn assert_echo(stream: &mut TcpStream) {
    exchange(stream, b"hello", b"hello");
    exchange(stream, b"world", b"world");
}

#[test]
fn socks5_connect_without_authentication() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    open_tunnel(&mut stream, echo());
    assert_echo(&mut stream);
    manager.shutdown();
}

#[test]
fn socks5_reply_has_the_bound_address() {
    // The destination tells the address that the connection comes from
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = listener.local_addr().unwrap();
    let (peer, receiver) = mpsc::channel();
    thread::spawn(move || {
        let (_stream, address) = listener.accept().unwrap();
        peer.send(address).unwrap();
        thread::sleep(Duration::from_secs(1));
    });
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    let bound = connected(&mut stream, &socks5_connect(destination));
    assert_eq!(
        bound,
        receiver.recv_timeout(Duration::from_secs(5)).unwrap()
    );
    manager.shutdown();
}

#[test]
fn socks5_connect_to_a_host() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let destination = echo();
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    let mut request = vec![0x05, 0x01, 0x00, 0x03, 9];
    request.extend_from_slice(b"127.0.0.1");
    request.extend_from_slice(&destination.port().to_be_bytes());
    // The reply has the IPv4 address that the server is bound to, not the host
    connected(&mut stream, &request);
    assert_echo(&mut stream);
    manager.shutdown();
}

#[test]
fn socks5_connect_to_a_host_name() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let destination = echo();
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    let mut request = vec![0x05, 0x01, 0x00, 0x03, 9];
    request.extend_from_slice(b"localhost");
    request.extend_from_slice(&destination.port().to_be_bytes());
    connected(&mut stream, &request);
    assert_echo(&mut stream);
    manager.shutdown();
}

#[test]
fn socks5_connect_with_a_password() {
    let (manager, proxy) = start(SocksReceiveHandler::new().set_password("ada", "pw"));
    let destination = echo();

    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x02\x00\x02", b"\x05\x02");
    exchange(&mut stream, b"\x01\x03ada\x02pw", b"\x01\x00");
    open_tunnel(&mut stream, destination);
    assert_echo(&mut stream);

    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x02\x00\x02", b"\x05\x02");
    exchange(&mut stream, b"\x01\x03ada\x03bad", b"\x01\xff");
    assert!(closed_by_peer(&mut stream));

    // The client does not offer the password, which the server requires
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\xff");
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn socks5_refused() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    exchange(
        &mut stream,
        &socks5_connect(closed()),
        b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn socks5_unsupported_command() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    let mut request = socks5_connect(echo());
    request[1] = 0x02;
    exchange(
        &mut stream,
        &request,
        b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

fn socks4_request(destination: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(destination) = destination else {
        unreachable!()
    };
    let mut request = vec![0x04, 0x01];
    request.extend_from_slice(&destination.port().to_be_bytes());
    request.extend_from_slice(&destination.ip().octets());
    request.push(0);
    request
}

#[test]
fn socks4_connect() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(
        &mut stream,
        &socks4_request(echo()),
        b"\x00\x5a\x00\x00\x00\x00\x00\x00",
    );
    assert_echo(&mut stream);
    manager.shutdown();
}

#[test]
fn socks4a_connect_to_a_host() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let destination = echo();
    let mut stream = connect(proxy);
    let mut request = vec![0x04, 0x01];
    request.extend_from_slice(&destination.port().to_be_bytes());
    request.extend_from_slice(&[0, 0, 0, 1, 0]);
    request.extend_from_slice(b"127.0.0.1\0");
    exchange(&mut stream, &request, b"\x00\x5a\x00\x00\x00\x00\x00\x00");
    assert_echo(&mut stream);
    manager.shutdown();
}

#[test]
fn socks4_refused() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(
        &mut stream,
        &socks4_request(closed()),
        b"\x00\x5b\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn the_whole_handshake_and_data_in_one_packet() {
    let (manager, proxy) = start(SocksReceiveHandler::new().set_password("ada", "pw"));
    let destination = echo();
    let mut stream = connect(proxy);
    let mut request = b"\x05\x01\x02\x01\x03ada\x02pw".to_vec();
    request.extend_from_slice(&socks5_connect(destination));
    request.extend_from_slice(b"hello");
    exchange(&mut stream, &request, b"\x05\x02\x01\x00");
    bound(&mut stream);
    exchange(&mut stream, b"", b"hello");
    assert_echo(&mut stream);
    manager.shutdown();
}

#[test]
fn a_client_that_does_not_speak_socks() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn relays_a_lot_of_data() {
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    open_tunnel(&mut stream, echo());
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();

    // Writing and reading at the same time, as the echo server sends everything back
    let data: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    let mut writer = stream.try_clone().unwrap();
    let sent = data.clone();
    let writing = thread::spawn(move || writer.write_all(&sent).unwrap());
    let mut received = vec![0; data.len()];
    stream.read_exact(&mut received).unwrap();
    writing.join().unwrap();
    assert!(received == data);
    manager.shutdown();
}

#[test]
fn the_destination_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = listener.local_addr().unwrap();
    thread::spawn(move || drop(listener.accept().unwrap()));
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    open_tunnel(&mut stream, destination);
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn the_client_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = listener.local_addr().unwrap();
    let (closed, receiver) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        closed.send(closed_by_peer(&mut stream)).unwrap();
    });
    let (manager, proxy) = start(SocksReceiveHandler::new());
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    open_tunnel(&mut stream, destination);
    drop(stream);
    assert!(receiver.recv_timeout(Duration::from_secs(5)).unwrap());
    manager.shutdown();
}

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
        if event.downcast_mut::<ReadyEvent>().is_some() {
            self.events.send(String::from("connected")).ok();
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

    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }

    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.events.send(String::from("disconnect")).ok();
        channel.on_channel_disconnect();
        Ok(())
    }
}

fn through_the_proxy<H>(handler: H, proxy: SocketAddr) -> Vec<String>
where
    H: ListenerAdapter<BytesMut, BytesMut> + Clone + Sync + 'static,
{
    let (events, receiver) = mpsc::channel();
    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener(handler)
        .add_event_listener(App { events })
        .build()
        .unwrap();
    manager.connect(proxy).unwrap();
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

#[test]
fn the_send_handlers_connect_through_it() {
    let (manager, proxy) = start(SocksReceiveHandler::new().set_password("ada", "pw"));
    let destination = echo();
    let socks5 = Socks5SendHandler::new(destination)
        .set_password("ada", "pw")
        .unwrap();
    assert_eq!(
        through_the_proxy(socks5, proxy),
        ["connected", "ready", "data ping", "disconnect"]
    );

    let (open, open_proxy) = start(SocksReceiveHandler::new());
    let socks5 = Socks5SendHandler::host("127.0.0.1", destination.port()).unwrap();
    assert_eq!(
        through_the_proxy(socks5, open_proxy),
        ["connected", "ready", "data ping", "disconnect"]
    );
    let socks4 = Socks4SendHandler::new(std::net::SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        destination.port(),
    ));
    assert_eq!(
        through_the_proxy(socks4, open_proxy),
        ["connected", "ready", "data ping", "disconnect"]
    );
    let socks4a = Socks4SendHandler::host("127.0.0.1", destination.port())
        .unwrap()
        .set_username("ada")
        .unwrap();
    assert_eq!(
        through_the_proxy(socks4a, open_proxy),
        ["connected", "ready", "data ping", "disconnect"]
    );

    // A wrong password, and a destination that refuses
    let wrong = Socks5SendHandler::new(destination)
        .set_password("ada", "bad")
        .unwrap();
    let seen = through_the_proxy(wrong, proxy);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].ends_with(", status: FAILURE(255)"), "{seen:?}");
    let refused = through_the_proxy(Socks5SendHandler::new(closed()), open_proxy);
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(
        refused[0].ends_with(", status: CONNECTION_REFUSED(5)"),
        "{refused:?}"
    );
    manager.shutdown();
    open.shutdown();
}

#[test]
fn socks5_request_that_can_not_be_read() {
    let (manager, proxy) = start(SocksReceiveHandler::new());

    // The type of the address is not known, which SOCKS5 has a status for
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    exchange(
        &mut stream,
        b"\x05\x01\x00\x09\x7f\x00\x00\x01\x00\x50",
        b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));

    // Any other reason is a general failure
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    exchange(
        &mut stream,
        b"\x04\x01\x00\x01\x7f\x00\x00\x01\x00\x50",
        b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn socks4_is_refused_when_there_has_to_be_a_password() {
    let (manager, proxy) = start(SocksReceiveHandler::new().set_password("ada", "pw"));
    // SOCKS4 cannot authenticate and would connect without the password
    let mut stream = connect(proxy);
    exchange(
        &mut stream,
        &socks4_request(echo()),
        b"\x00\x5b\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn authentication() {
    let handler = SocksReceiveHandler::new()
        .set_authentication(|username, password| username == b"ada" && password.len() == 2);
    let (manager, proxy) = start(handler);
    let destination = echo();

    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x02", b"\x05\x02");
    exchange(&mut stream, b"\x01\x03ada\x02xx", b"\x01\x00");
    open_tunnel(&mut stream, destination);
    assert_echo(&mut stream);

    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x02", b"\x05\x02");
    exchange(&mut stream, b"\x01\x03ada\x03xxx", b"\x01\xff");
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn address_filter() {
    let allowed = echo();
    let denied = echo();
    let port = allowed.port();
    let (manager, proxy) =
        start(SocksReceiveHandler::new().set_address_filter(move |address| address.port() == port));

    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    open_tunnel(&mut stream, allowed);
    assert_echo(&mut stream);

    // FORBIDDEN, for an address and for a host name that is resolved to the same address
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    exchange(
        &mut stream,
        &socks5_connect(denied),
        b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    let mut request = vec![0x05, 0x01, 0x00, 0x03, 9];
    request.extend_from_slice(b"127.0.0.1");
    request.extend_from_slice(&denied.port().to_be_bytes());
    // A failure always has the IPv4 zero address, for any address type in the request
    exchange(
        &mut stream,
        &request,
        b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));

    let mut stream = connect(proxy);
    exchange(
        &mut stream,
        &socks4_request(allowed),
        b"\x00\x5a\x00\x00\x00\x00\x00\x00",
    );
    assert_echo(&mut stream);
    let mut stream = connect(proxy);
    exchange(
        &mut stream,
        &socks4_request(denied),
        b"\x00\x5b\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn socks5_private_authentication() {
    let method = Authentication::Private(0x80);
    let (manager, proxy) = start(
        SocksReceiveHandler::new()
            .set_token(method, b"tok".to_vec())
            .unwrap(),
    );
    let destination = echo();

    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x02\x00\x80", b"\x05\x80");
    exchange(&mut stream, b"\x01\x03tok", b"\x01\x00");
    open_tunnel(&mut stream, destination);
    assert_echo(&mut stream);

    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x02\x00\x80", b"\x05\x80");
    exchange(&mut stream, b"\x01\x03bad", b"\x01\xff");
    assert!(closed_by_peer(&mut stream));

    // The client does not offer the method, and a server that requires authentication does not let it in without
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\xff");
    assert!(closed_by_peer(&mut stream));
    let mut stream = connect(proxy);
    exchange(
        &mut stream,
        &socks4_request(destination),
        b"\x00\x5b\x00\x00\x00\x00\x00\x00",
    );
    assert!(closed_by_peer(&mut stream));
    manager.shutdown();
}

#[test]
fn password_and_private_authentication() {
    let handler = SocksReceiveHandler::new()
        .set_password("ada", "pw")
        .set_token(Authentication::Private(0x80), b"tok".to_vec())
        .unwrap();
    let (manager, proxy) = start(handler);
    let destination = echo();

    // A client that offers both is asked for the password
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x02\x80\x02", b"\x05\x02");
    exchange(&mut stream, b"\x01\x03ada\x02pw", b"\x01\x00");
    open_tunnel(&mut stream, destination);
    assert_echo(&mut stream);

    // A client that offers the private method only is asked for the token
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x80", b"\x05\x80");
    exchange(&mut stream, b"\x01\x03tok", b"\x01\x00");
    open_tunnel(&mut stream, destination);
    assert_echo(&mut stream);
    manager.shutdown();
}

#[test]
fn private_method_that_is_not_private() {
    for method in [
        Authentication::Missing,
        Authentication::Password,
        Authentication::Unknown(0x7f),
    ] {
        assert!(
            SocksReceiveHandler::new()
                .set_token(method, b"tok".to_vec())
                .is_err()
        );
    }
}

#[test]
fn the_send_handler_authenticates_with_a_private_method() {
    let (manager, proxy) = start(
        SocksReceiveHandler::new()
            .set_token(Authentication::Private(0x80), b"tok".to_vec())
            .unwrap(),
    );
    let destination = echo();
    let handler = Socks5SendHandler::new(destination)
        .set_token(Authentication::Private(0x80), b"tok".to_vec())
        .unwrap();
    assert_eq!(
        through_the_proxy(handler, proxy),
        ["connected", "ready", "data ping", "disconnect"]
    );
    let handler = Socks5SendHandler::new(destination)
        .set_token(Authentication::Private(0x80), b"bad".to_vec())
        .unwrap();
    let seen = through_the_proxy(handler, proxy);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].ends_with(", status: FAILURE(255)"), "{seen:?}");
    manager.shutdown();
}

/// A context that is established after one token of each side, and that marks the protected messages.
#[derive(Default)]
struct MarkedContext {
    first: &'static [u8],
    established: bool,
}

impl SecurityContext for MarkedContext {
    fn process(&mut self, token: Option<&[u8]>) -> io::Result<Option<Vec<u8>>> {
        match token {
            None => Ok(Some(self.first.to_vec())),
            Some(b"hello") => {
                self.established = true;
                Ok(Some(b"welcome".to_vec()))
            }
            Some(b"welcome") => {
                self.established = true;
                Ok(None)
            }
            Some(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong token",
            )),
        }
    }

    fn is_ready(&self) -> bool {
        self.established
    }

    fn encrypt(&mut self, confidential: bool, message: &[u8]) -> io::Result<Vec<u8>> {
        Ok([&[if confidential { b'c' } else { b'i' }], message].concat())
    }

    fn decrypt(&mut self, token: &[u8]) -> io::Result<Vec<u8>> {
        match token.split_first() {
            Some((b'c' | b'i', message)) => Ok(message.to_vec()),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "not protected")),
        }
    }
}

fn marked_context(
    first: &'static [u8],
) -> impl Fn() -> io::Result<Box<dyn SecurityContext>> + Send + Sync + 'static {
    move || {
        Ok(Box::new(MarkedContext {
            first,
            established: false,
        }))
    }
}

// A message that is protected with confidentiality
fn encrypted(data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len() + 1).unwrap().to_be_bytes();
    [&[0x01, 0x03], &length[..], b"c", data].concat()
}

#[test]
fn socks5_gssapi_authentication() {
    let (manager, proxy) = start(
        SocksReceiveHandler::new()
            .set_gssapi(marked_context(b""), PrivacyLevel::Confidentiality)
            .unwrap(),
    );
    let destination = echo();

    // The client asks for integrity and gets confidentiality, then every message is protected
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x02\x00\x01", b"\x05\x01");
    exchange(
        &mut stream,
        b"\x01\x01\x00\x05hello",
        b"\x01\x01\x00\x07welcome",
    );
    exchange(
        &mut stream,
        b"\x01\x02\x00\x02i\x01",
        b"\x01\x02\x00\x02i\x02",
    );
    // The reply is protected too: the header of a message with 11 bytes, then the reply
    exchange(
        &mut stream,
        &encrypted(&socks5_connect(destination)),
        b"\x01\x03\x00\x0bc",
    );
    bound(&mut stream);
    exchange(&mut stream, &encrypted(b"ping"), &encrypted(b"ping"));

    // A wrong token, and data that is not protected
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x01", b"\x05\x01");
    exchange(&mut stream, b"\x01\x01\x00\x03bad", b"\x01\xff");
    assert!(closed_by_peer(&mut stream));
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x01", b"\x05\x01");
    exchange(
        &mut stream,
        b"\x01\x01\x00\x05hello",
        b"\x01\x01\x00\x07welcome",
    );
    exchange(
        &mut stream,
        b"\x01\x02\x00\x02c\x02",
        b"\x01\x02\x00\x02i\x02",
    );
    stream.write_all(&socks5_connect(destination)).unwrap();
    assert!(closed_by_peer(&mut stream));

    // Only GSS-API is accepted
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\xff");
    assert!(closed_by_peer(&mut stream));
    assert!(
        SocksReceiveHandler::new()
            .set_gssapi(marked_context(b""), PrivacyLevel::Unknown(4))
            .is_err()
    );
    manager.shutdown();
}

#[test]
fn the_send_handler_authenticates_with_gssapi() {
    let (manager, proxy) = start(
        SocksReceiveHandler::new()
            .set_gssapi(marked_context(b""), PrivacyLevel::Confidentiality)
            .unwrap(),
    );
    let destination = echo();
    let handler = Socks5SendHandler::new(destination)
        .set_gssapi(marked_context(b"hello"), PrivacyLevel::Integrity)
        .unwrap();
    assert_eq!(handler.authentication(), "gssapi");
    assert_eq!(
        through_the_proxy(handler, proxy),
        ["connected", "ready", "data ping", "disconnect"]
    );
    let handler = Socks5SendHandler::new(destination)
        .set_gssapi(marked_context(b"bad"), PrivacyLevel::Integrity)
        .unwrap();
    let seen = through_the_proxy(handler, proxy);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[0].ends_with("the server rejected the GSS-API authentication"),
        "{seen:?}"
    );
    assert!(
        Socks5SendHandler::new(destination)
            .set_gssapi(marked_context(b""), PrivacyLevel::Unknown(4))
            .is_err()
    );
    manager.shutdown();
}

#[test]
fn idle_timeout() {
    // The destination accepts the connection and says nothing
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = listener.local_addr().unwrap();
    let (closed, receiver) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        closed.send(closed_by_peer(&mut stream)).unwrap();
    });
    let (manager, proxy) =
        start(SocksReceiveHandler::new().set_idle_timeout(Duration::from_millis(300)));
    let mut stream = connect(proxy);
    exchange(&mut stream, b"\x05\x01\x00", b"\x05\x00");
    open_tunnel(&mut stream, destination);
    // Neither side sends data, and the server closes both connections after the idle timeout
    assert!(closed_by_peer(&mut stream));
    assert!(receiver.recv_timeout(Duration::from_secs(5)).unwrap());
    manager.shutdown();
}

struct Capture {
    records: std::sync::Mutex<Vec<(log::Level, String)>>,
}

impl log::Log for Capture {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        if record.target().starts_with("libev_socks") {
            self.records
                .lock()
                .unwrap()
                .push((record.level(), record.args().to_string()));
        }
    }

    fn flush(&self) {}
}

static CAPTURE: Capture = Capture {
    records: std::sync::Mutex::new(Vec::new()),
};

#[test]
fn logs() {
    log::set_logger(&CAPTURE).ok();
    log::set_max_level(log::LevelFilter::Debug);
    let (manager, proxy) = start(SocksReceiveHandler::new().set_password("ada", "hunter2"));
    let destination = echo();

    let mut good = connect(proxy);
    exchange(&mut good, b"\x05\x01\x02", b"\x05\x02");
    exchange(&mut good, b"\x01\x03ada\x07hunter2", b"\x01\x00");
    open_tunnel(&mut good, destination);
    assert_echo(&mut good);
    let mut bad = connect(proxy);
    exchange(&mut bad, b"\x05\x01\x02", b"\x05\x02");
    exchange(&mut bad, b"\x01\x03ada\x07hunter3", b"\x01\xff");
    assert!(closed_by_peer(&mut bad));
    let mut refused = connect(proxy);
    exchange(&mut refused, b"\x05\x01\x02", b"\x05\x02");
    exchange(&mut refused, b"\x01\x03ada\x07hunter2", b"\x01\x00");
    exchange(
        &mut refused,
        &socks5_connect(closed()),
        b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00",
    );

    // The lines of every client start with its address, and the other tests log too
    let lines = |stream: &TcpStream| -> Vec<(log::Level, String)> {
        let peer = stream.local_addr().unwrap().to_string();
        let records = CAPTURE.records.lock().unwrap();
        records
            .iter()
            .filter(|(_, line)| line.starts_with(&peer))
            .cloned()
            .collect()
    };
    let has = |lines: &[(log::Level, String)], level, text: &str| {
        lines
            .iter()
            .any(|(l, line)| *l == level && line.contains(text))
    };
    let good_lines = lines(&good);
    assert!(
        has(
            &good_lines,
            log::Level::Debug,
            "socks5 authentication method PASSWORD"
        ),
        "{good_lines:?}"
    );
    assert!(
        has(
            &good_lines,
            log::Level::Debug,
            "socks5 password authentication succeeded"
        ),
        "{good_lines:?}"
    );
    assert!(
        has(
            &good_lines,
            log::Level::Debug,
            &format!("socks5 CONNECT {destination}")
        ),
        "{good_lines:?}"
    );
    assert!(
        has(
            &good_lines,
            log::Level::Debug,
            &format!("connected to {destination}")
        ),
        "{good_lines:?}"
    );
    let bad_lines = lines(&bad);
    assert!(
        has(
            &bad_lines,
            log::Level::Warn,
            "socks5 password authentication failed"
        ),
        "{bad_lines:?}"
    );
    let refused_lines = lines(&refused);
    assert!(
        has(&refused_lines, log::Level::Warn, "failed to connect to"),
        "{refused_lines:?}"
    );

    // No password and no user name in any of it
    for (_, line) in CAPTURE.records.lock().unwrap().iter() {
        assert!(!line.contains("hunter") && !line.contains("ada"), "{line}");
    }
    manager.shutdown();
}
