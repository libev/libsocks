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

use crate::entities::Destination;
use crate::interactions::ConnectNode;
use crate::requests::socket_client::{Channel, SocketClient};
use crate::requests::{Socks4ResponseStatus, SocksCommandType, SocksMessage};
use crate::utils::checks::not_longer;
use bytes::BytesMut;
use libev::hooks::{EventListener, ListenerAdapter};
use std::io;
use std::net::SocketAddrV4;
use std::time::Duration;

/// Handler that establishes a blind forwarding proxy tunnel using the
/// [SOCKS4](https://www.openssh.com/txt/socks4.protocol) protocol, and SOCKS4a for a host name.
///
/// Add it as an event listener of a [`SocketManager`](libev::SocketManager) before the listeners of the
/// application, then connect to the server. The next listeners get
/// [`on_ready`](libev::hooks::ListenerAdapter::on_ready) once the server has connected to the destination,
/// with a [`ReadyEvent`](crate::events::ReadyEvent) right before it. If the attempt fails they get an
/// [`ErrorEvent`](crate::events::ErrorEvent) instead.
#[derive(Clone, Debug)]
pub struct Socks4SendHandler {
    client: SocketClient<Socks4ConnectNode>,
}

impl Socks4SendHandler {
    /// Creates a handler that connects to the specified IPv4 address.
    pub fn new(destination: SocketAddrV4) -> Self {
        Self {
            client: SocketClient::new(
                Socks4ConnectNode::default(),
                Destination::resolved(destination.into()),
            ),
        }
    }

    /// Creates a handler that connects to the specified host, which the server resolves.
    ///
    /// # Errors
    ///
    /// Returns an error if the host name is not valid, or longer than 255 bytes in ASCII.
    pub fn host(host: impl Into<String>, port: u16) -> io::Result<Self> {
        Ok(Self {
            client: SocketClient::new(
                Socks4ConnectNode::default(),
                Destination::host(host.into(), port)?,
            ),
        })
    }

    /// Sets the user ID that is sent to the server. An empty user ID counts as none.
    ///
    /// # Errors
    ///
    /// Returns an error if the user ID is longer than 255 bytes.
    pub fn set_username(mut self, username: impl Into<String>) -> io::Result<Self> {
        let username = username.into();
        not_longer("username", username.len())?;
        self.client.node_mut().username = Some(username).filter(|username| !username.is_empty());
        Ok(self)
    }

    /// Sets the timeout of the handshake, after which the channel is closed. `0` disables it.
    ///
    /// Default: `10` seconds
    pub fn set_timeout(mut self, timeout: Duration) -> Self {
        self.client.set_timeout(timeout);
        self
    }

    /// This value is the timeout of the handshake.
    ///
    /// Can be set using [`set_timeout`](Self::set_timeout).
    pub fn timeout(&self) -> Duration {
        self.client.timeout()
    }

    /// Returns the address of the destination to connect to via the server.
    pub fn destination(&self) -> &Destination {
        self.client.destination()
    }

    /// Returns the name of the proxy protocol in use, `socks4`.
    pub fn version(&self) -> &'static str {
        self.client.node().version()
    }

    /// Returns the name of the authentication scheme in use, `username` or `none`.
    pub fn authentication(&self) -> &'static str {
        self.client.node().authentication()
    }

    /// Returns the user ID, or `None` if none is set.
    pub fn username(&self) -> Option<&str> {
        self.client.node().username.as_deref()
    }
}

impl EventListener<BytesMut, BytesMut> for Socks4SendHandler {}

impl ListenerAdapter<BytesMut, BytesMut> for Socks4SendHandler {
    async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.client.on_ready(channel)
    }

    async fn on_message_received(
        &mut self,
        channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        self.client.on_message_received(channel, message)
    }

    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.client.on_channel_disconnect(channel)
    }

    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        self.client.write(channel, message)
    }
}

#[derive(Clone, Debug, Default)]
struct Socks4ConnectNode {
    username: Option<String>,
    done: bool,
}

impl ConnectNode for Socks4ConnectNode {
    fn version(&self) -> &'static str {
        "socks4"
    }

    fn authentication(&self) -> &'static str {
        if self.username.is_some() {
            "username"
        } else {
            "none"
        }
    }

    fn run(&mut self, destination: &Destination) -> SocksMessage {
        self.done = false;
        SocksMessage::Socks4CommandRequest {
            command_type: SocksCommandType::Connect,
            address: destination.address.clone(),
            port: destination.port,
            user_id: self.username.clone().unwrap_or_default(),
        }
    }

    fn handle_response(
        &mut self,
        _destination: &Destination,
        response: SocksMessage,
    ) -> Result<Option<SocksMessage>, String> {
        match response {
            SocksMessage::Socks4CommandResponse { status, .. } => command_response(self, status),
            message => Err(format!("unexpected message: {message:?}")),
        }
    }

    fn is_done(&self) -> bool {
        self.done
    }
}

// This is the only message from the server
fn command_response(
    node: &mut Socks4ConnectNode,
    status: Socks4ResponseStatus,
) -> Result<Option<SocksMessage>, String> {
    if status.is_ok() {
        node.done = true;
        Ok(None)
    } else {
        Err(format!("status: {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::SocksAddress;
    use std::net::Ipv4Addr;

    fn response(status: Socks4ResponseStatus) -> SocksMessage {
        SocksMessage::Socks4CommandResponse {
            status,
            address: Ipv4Addr::UNSPECIFIED,
            port: 0,
        }
    }

    #[test]
    fn handshake() {
        let handler = Socks4SendHandler::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80));
        assert_eq!(
            (
                handler.version(),
                handler.authentication(),
                handler.username()
            ),
            ("socks4", "none", None)
        );
        let destination = Destination::resolved(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80).into());
        let mut node = handler.client.node().clone();
        let request = SocksMessage::Socks4CommandRequest {
            command_type: SocksCommandType::Connect,
            address: SocksAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: 80,
            user_id: String::new(),
        };
        assert_eq!(node.run(&destination), request);
        assert!(!node.is_done());
        let error = node
            .handle_response(
                &destination,
                response(Socks4ResponseStatus::RejectedOrFailed),
            )
            .unwrap_err();
        assert_eq!(error, "status: REJECTED_OR_FAILED(91)");
        assert!(node.handle_response(&destination, request.clone()).is_err());
        assert!(!node.is_done());
        assert_eq!(
            node.handle_response(&destination, response(Socks4ResponseStatus::Success)),
            Ok(None)
        );
        assert!(node.is_done());
        // Every channel runs it from the beginning
        assert_eq!(node.run(&destination), request);
        assert!(!node.is_done());
    }

    #[test]
    fn host_set_username() {
        let handler = Socks4SendHandler::host("example.com", 80)
            .unwrap()
            .set_username("ada")
            .unwrap();
        assert_eq!(
            (handler.authentication(), handler.username()),
            ("username", Some("ada"))
        );
        assert_eq!(handler.destination().to_string(), "example.com:80");
        let destination = Destination::host(String::from("example.com"), 80).unwrap();
        let request = SocksMessage::Socks4CommandRequest {
            command_type: SocksCommandType::Connect,
            address: SocksAddress::Host(String::from("example.com")),
            port: 80,
            user_id: String::from("ada"),
        };
        assert_eq!(handler.client.node().clone().run(&destination), request);
        // An empty username counts as missing
        let handler = Socks4SendHandler::host("example.com", 80)
            .unwrap()
            .set_username("")
            .unwrap();
        assert_eq!(
            (handler.authentication(), handler.username()),
            ("none", None)
        );
    }

    #[test]
    fn invalid_arguments() {
        let handler = || Socks4SendHandler::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80));
        assert!(handler().set_username("a".repeat(256)).is_err());
        assert!(handler().set_username("a".repeat(255)).is_ok());
        assert!(Socks4SendHandler::host("a".repeat(256), 80).is_err());
    }
}
