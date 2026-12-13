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
use libev::{DefaultSocketManagerBuilder, ManagerBase};
use libev_socks::events::{ErrorEvent, ReadyEvent};
use libev_socks::handle::Socks5SendHandler;
use std::sync::mpsc::{self, Sender};
use std::{env, io};

type Channel = BufferedChannel<BytesMut, BytesMut>;

// Every channel uses its own clone of the listener, so it has to implement Clone
#[derive(Clone)]
struct HttpRequestExample {
    host: String,
    done: Sender<()>,
}

// The events of libev-socks are user defined events of libev. on_generic_event gets them
impl EventListener<BytesMut, BytesMut> for HttpRequestExample {
    async fn on_generic_event(
        &mut self,
        channel: &mut Channel,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<ReadyEvent>() {
            // Fired right before on_ready, once the server has connected to the destination
            println!(
                "Connected to {} with {} through {:?}",
                event.destination(),
                event.version(),
                event.remote_address()
            );
        } else if let Some(event) = event.downcast_mut::<ErrorEvent>() {
            // Fired instead of on_ready, the channel is closed right after it
            println!("Failed to connect: {}", event.error().message());
        } else {
            // Every other event is passed on to the next listener
            channel.on_generic_event(event);
        }
        Ok(())
    }
}

impl ListenerAdapter<BytesMut, BytesMut> for HttpRequestExample {
    // This overrides the method called on_ready of ListenerAdapter
    // It gets called once the handshake is done and the channel is connected to the destination
    async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.host
        );
        channel
            .send_message(BytesMut::from(request.as_bytes()))
            .await
    }

    // Gets called for every part of the response of the destination
    async fn on_message_received(
        &mut self,
        _channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        print!("{}", String::from_utf8_lossy(&message));
        Ok(())
    }

    // Gets called once the destination closes the connection, or the handshake failed
    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.done.send(()).ok();
        channel.on_channel_disconnect();
        Ok(())
    }

    // It handles every message sent by this listener, this one passes it on to the handler unchanged
    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

// Sends an HTTP request to a destination via a SOCKS5 server:
//   cargo run --example http_request -- [server] [host:port] [username:password]
//
// Start the server of the other example first: cargo run --example address_filter
fn main() -> io::Result<()> {
    // The address of the server, the destination and the credentials can be provided from the command line
    let address = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("127.0.0.1:1080"));
    let destination = env::args()
        .nth(2)
        .unwrap_or_else(|| String::from("example.com:80"));
    let (host, port) = destination
        .rsplit_once(':')
        .unwrap_or((destination.as_str(), "80"));
    let port = port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "port must be a number"))?;

    // host(...) sends the host name, and the server resolves it
    // Use new(...) with an address to resolve it yourself
    let mut handler = Socks5SendHandler::host(host, port)?;
    if let Some(credentials) = env::args().nth(3) {
        let (username, password) = credentials
            .split_once(':')
            .unwrap_or((credentials.as_str(), ""));
        handler = handler.set_password(username, password)?;
    }

    // To start the socket manager, you have to use the DefaultSocketManagerBuilder
    let (done, finished) = mpsc::channel();
    let manager = DefaultSocketManagerBuilder::new()
        // The handler goes first, so it sees the channel before your listener does
        .add_event_listener(handler)
        .add_event_listener(HttpRequestExample {
            host: host.to_owned(),
            done,
        })
        // Once you're done configuring your socket manager, call build to start it
        .build()?;

    // connect(...) connects to the server, and the handler connects to the destination
    manager.connect(address)?.get()?;

    // Wait until the destination closes the connection
    finished.recv().ok();
    manager.shutdown();
    Ok(())
}
