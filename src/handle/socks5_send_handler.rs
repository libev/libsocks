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
use crate::interactions::{
    Authentication, PrivacyLevel, Secret, SecurityContext, authentication, gssapi,
};
use crate::requests::socket_client::{Channel, SocketClient};
use crate::requests::wrapper::{ContextFactory, SharedContext, Wrapper};
use crate::requests::{Socks5ResponseStatus, SocksCommandType, SocksMessage};
use crate::utils::checks::not_longer;
use bytes::BytesMut;
use libev::hooks::{EventListener, ListenerAdapter};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Handler that establishes a blind forwarding proxy tunnel using
/// [SOCKS Protocol Version 5](https://www.rfc-editor.org/rfc/rfc1928).
///
/// Add it as an event listener of a [`SocketManager`](libev::SocketManager) before the listeners of the
/// application, then connect to the server. The next listeners get
/// [`on_ready`](libev::hooks::ListenerAdapter::on_ready) once the server has connected to the destination,
/// with a [`ReadyEvent`](crate::events::ReadyEvent) right before it. If the attempt fails they get an
/// [`ErrorEvent`](crate::events::ErrorEvent) instead.
#[derive(Clone, Debug)]
pub struct Socks5SendHandler {
    client: SocketClient<Socks5ConnectNode>,
}

impl Socks5SendHandler {
    /// Creates a handler that connects to the specified address.
    pub fn new(destination: SocketAddr) -> Self {
        Self {
            client: SocketClient::new(
                Socks5ConnectNode::default(),
                Destination::resolved(destination),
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
                Socks5ConnectNode::default(),
                Destination::host(host.into(), port)?,
            ),
        })
    }

    /// Sets the username and the password that are sent to the server, with username-password authentication.
    /// They may hold any bytes. Both empty count as none. Replaces the token of [`set_token`](Self::set_token) and
    /// the context of [`set_gssapi`](Self::set_gssapi).
    ///
    /// # Errors
    ///
    /// Returns an error if only one of the username and the password is empty, or if one is longer than 255 bytes.
    pub fn set_password(
        mut self,
        username: impl Into<Vec<u8>>,
        password: impl Into<Vec<u8>>,
    ) -> io::Result<Self> {
        let (username, password) = (username.into(), password.into());
        not_longer("username", username.len())?;
        not_longer("password", password.len())?;
        // RFC 1929 has from 1 to 255 bytes in each
        if username.is_empty() != password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "username and password may not be empty",
            ));
        }
        let node = self.client.node_mut();
        node.credentials = Some((username, password)).filter(|(username, _)| !username.is_empty());
        node.token = None;
        node.gssapi = None;
        Ok(self)
    }

    /// Sets the private authentication method and the token that is sent to the server. Replaces the username
    /// and the password of [`set_password`](Self::set_password), and the context of [`set_gssapi`](Self::set_gssapi).
    ///
    /// # Errors
    ///
    /// Returns an error if the method is not private, see [`Authentication::is_private`], or if the token is empty or
    /// longer than 255 bytes.
    pub fn set_token(
        mut self,
        method: Authentication,
        token: impl Into<Vec<u8>>,
    ) -> io::Result<Self> {
        let token = token.into();
        if !method.is_private() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("method must be in 0x80-0xFE: {}", method.code()),
            ));
        }
        if token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "token may not be empty",
            ));
        }
        not_longer("token", token.len())?;
        let node = self.client.node_mut();
        node.credentials = None;
        node.gssapi = None;
        node.token = Some((method, token));
        Ok(self)
    }

    /// Sets GSS-API authentication, as defined in [RFC 1961](https://www.rfc-editor.org/rfc/rfc1961): the function
    /// that creates the security context of each connection, and the protection level to ask for. Every message
    /// after the handshake is protected with the context. Replaces the username, the password and the token.
    ///
    /// # Errors
    ///
    /// Returns an error if the protection level is not supported.
    pub fn set_gssapi(
        mut self,
        context: impl Fn() -> io::Result<Box<dyn SecurityContext>> + Send + Sync + 'static,
        privacy_level: PrivacyLevel,
    ) -> io::Result<Self> {
        if let PrivacyLevel::Unknown(code) = privacy_level {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("protection level {code} is not supported"),
            ));
        }
        let node = self.client.node_mut();
        node.credentials = None;
        node.token = None;
        node.gssapi = Some(GssapiConfig {
            context: Arc::new(context),
            privacy_level,
        });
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

    /// Returns the name of the proxy protocol in use, `socks5`.
    pub fn version(&self) -> &'static str {
        self.client.node().version()
    }

    /// Returns the name of the authentication scheme in use: `none`, `password`, `private` or `gssapi`.
    pub fn authentication(&self) -> &'static str {
        self.client.node().authentication()
    }

    /// Returns the username, or `None` if none is set.
    pub fn username(&self) -> Option<&[u8]> {
        self.client
            .node()
            .credentials
            .as_ref()
            .map(|(username, _)| username.as_slice())
    }

    /// Returns the password, or `None` if none is set.
    pub fn password(&self) -> Option<&[u8]> {
        self.client
            .node()
            .credentials
            .as_ref()
            .map(|(_, password)| password.as_slice())
    }
}

impl EventListener<BytesMut, BytesMut> for Socks5SendHandler {}

impl ListenerAdapter<BytesMut, BytesMut> for Socks5SendHandler {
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

#[derive(Clone)]
struct GssapiConfig {
    context: Arc<ContextFactory>,
    privacy_level: PrivacyLevel,
}

impl fmt::Debug for GssapiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GssapiConfig")
            .field("privacy_level", &self.privacy_level)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Default)]
struct Socks5ConnectNode {
    credentials: Option<(Vec<u8>, Vec<u8>)>,
    token: Option<(Authentication, Vec<u8>)>,
    gssapi: Option<GssapiConfig>,
    // The GSS-API state of the connection
    context: Option<SharedContext>,
    wrapper: Option<Wrapper>,
    next_packet: Option<SocksMessage>,
    done: bool,
}

impl Socks5ConnectNode {
    fn method(&self) -> Authentication {
        match (&self.gssapi, &self.token, &self.credentials) {
            (Some(_), _, _) => Authentication::Gssapi,
            (None, Some((method, _)), _) => *method,
            (None, None, Some(_)) => Authentication::Password,
            (None, None, None) => Authentication::Missing,
        }
    }

    fn connect_request(destination: &Destination) -> Option<SocksMessage> {
        Some(SocksMessage::Socks5CommandRequest {
            command_type: SocksCommandType::Connect,
            address: destination.address.clone(),
            port: destination.port,
        })
    }
}

impl ConnectNode for Socks5ConnectNode {
    fn version(&self) -> &'static str {
        "socks5"
    }

    fn authentication(&self) -> &'static str {
        match self.method() {
            method if method.is_private() => "private",
            Authentication::Password => "password",
            Authentication::Gssapi => "gssapi",
            _ => "none",
        }
    }

    fn run(&mut self, _destination: &Destination) -> SocksMessage {
        self.done = false;
        self.context = None;
        self.wrapper = None;
        self.next_packet = None;
        let methods = match self.method() {
            Authentication::Missing => vec![Authentication::Missing],
            method => vec![Authentication::Missing, method],
        };
        SocksMessage::Socks5InitialRequest { methods }
    }

    fn handle_response(
        &mut self,
        destination: &Destination,
        response: SocksMessage,
    ) -> Result<Option<SocksMessage>, String> {
        match response {
            SocksMessage::Socks5InitialResponse { method } => {
                initial_response(self, method, destination)
            }
            SocksMessage::Socks5PasswordAuthResponse { status } => {
                auth_response(status, destination)
            }
            SocksMessage::Socks5PrivateAuthResponse { status } => {
                auth_response(status, destination)
            }
            SocksMessage::Socks5GssapiMessage {
                message_type,
                token,
            } => handle_gssapi_message(self, destination, message_type, &token),
            SocksMessage::Socks5CommandResponse { status, .. } => command_response(self, status),
            message => Err(format!("unexpected message: {message:?}")),
        }
    }

    fn next_packet(&mut self) -> Option<SocksMessage> {
        self.next_packet.take()
    }

    fn wrapper(&self) -> Option<Wrapper> {
        self.wrapper.clone()
    }

    fn is_done(&self) -> bool {
        self.done
    }
}

fn initial_response(
    node: &mut Socks5ConnectNode,
    method: Authentication,
    destination: &Destination,
) -> Result<Option<SocksMessage>, String> {
    if method == Authentication::Missing {
        return Ok(Socks5ConnectNode::connect_request(destination));
    }
    // The server may only choose one of the methods that were sent
    match (&node.credentials, &node.token, &node.gssapi) {
        (Some((username, password)), _, _) if method == Authentication::Password => {
            Ok(Some(SocksMessage::Socks5PasswordAuthRequest {
                username: username.clone(),
                password: Secret::new(password.clone()),
            }))
        }
        (_, Some((private, token)), _) if method == *private => {
            Ok(Some(SocksMessage::Socks5PrivateAuthRequest {
                token: Secret::new(token.clone()),
            }))
        }
        (_, _, Some(settings)) if method == Authentication::Gssapi => {
            let context = (settings.context)()
                .map_err(|error| format!("failed to create the GSS-API context: {error}"))?;
            node.context = Some(SharedContext::new(context));
            process_token(node, None)
        }
        _ => Err(format!("unexpected authentication method: {method}")),
    }
}

// Sends the token of the context, and the protection level once the context is established
fn process_token(
    node: &mut Socks5ConnectNode,
    token: Option<&[u8]>,
) -> Result<Option<SocksMessage>, String> {
    let (Some(context), Some(settings)) = (&node.context, &node.gssapi) else {
        return Err(format!(
            "got unexpected GSS-API message {}",
            gssapi::MessageType::Authentication
        ));
    };
    let (output, established) = {
        let mut context = context.lock();
        let output = context
            .process(token)
            .map_err(|error| format!("failed to set up the GSS-API context: {error}"))?;
        (output, context.is_ready())
    };
    let protection = match established {
        true => Some(
            context
                .encode_privacy_level(settings.privacy_level)
                .map_err(|error| format!("failed to send the protection level: {error}"))?,
        ),
        false => None,
    };
    match (output, protection) {
        (token, protection) if !token.is_empty() => {
            node.next_packet = protection;
            Ok(Some(SocksMessage::Socks5GssapiMessage {
                message_type: gssapi::MessageType::Authentication,
                token,
            }))
        }
        (_, Some(protection)) => Ok(Some(protection)),
        (_, None) => Err(String::from("the GSS-API context does not provide a token")),
    }
}

fn handle_gssapi_message(
    node: &mut Socks5ConnectNode,
    destination: &Destination,
    message_type: gssapi::MessageType,
    token: &[u8],
) -> Result<Option<SocksMessage>, String> {
    let established = node
        .context
        .as_ref()
        .is_some_and(|context| context.lock().is_ready());
    match message_type {
        gssapi::MessageType::Authentication if !established => process_token(node, Some(token)),
        gssapi::MessageType::Protection if established => {
            let (Some(context), Some(settings)) = (&node.context, &node.gssapi) else {
                return Err(format!("got unexpected GSS-API message {message_type}"));
            };
            let chosen = context
                .privacy_level(token)
                .map_err(|error| format!("failed to read the protection level: {error}"))?;
            // The server may ask for more protection, but not for less
            if chosen != settings.privacy_level && chosen != PrivacyLevel::Confidentiality {
                return Err(format!("unexpected protection level: {chosen}"));
            }
            node.wrapper = Some(Wrapper::new(context.clone(), chosen));
            Ok(Socks5ConnectNode::connect_request(destination))
        }
        gssapi::MessageType::Abort => Err(String::from(
            "the server rejected the GSS-API authentication",
        )),
        message_type => Err(format!("got unexpected GSS-API message {message_type}")),
    }
}

// Received an authentication response from the server
fn auth_response(
    status: authentication::Status,
    destination: &Destination,
) -> Result<Option<SocksMessage>, String> {
    if status.is_ok() {
        Ok(Socks5ConnectNode::connect_request(destination))
    } else {
        Err(format!("status: {status}"))
    }
}

// This should be the last message from the server
fn command_response(
    node: &mut Socks5ConnectNode,
    status: Socks5ResponseStatus,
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

    fn destination() -> Destination {
        Destination::host(String::from("example.com"), 80).unwrap()
    }

    fn connect_request() -> Option<SocksMessage> {
        Some(SocksMessage::Socks5CommandRequest {
            command_type: SocksCommandType::Connect,
            address: SocksAddress::Host(String::from("example.com")),
            port: 80,
        })
    }

    fn initial(method: Authentication) -> SocksMessage {
        SocksMessage::Socks5InitialResponse { method }
    }

    fn command(status: Socks5ResponseStatus) -> SocksMessage {
        SocksMessage::Socks5CommandResponse {
            status,
            address: SocksAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
            port: 0,
        }
    }

    #[test]
    fn without_authentication() {
        let handler = Socks5SendHandler::host("example.com", 80).unwrap();
        assert_eq!(
            (handler.version(), handler.authentication()),
            ("socks5", "none")
        );
        assert_eq!(handler.destination().to_string(), "example.com:80");
        let mut node = handler.client.node().clone();
        assert_eq!(
            node.run(&destination()),
            SocksMessage::Socks5InitialRequest {
                methods: vec![Authentication::Missing]
            }
        );
        assert_eq!(
            node.handle_response(&destination(), initial(Authentication::Missing)),
            Ok(connect_request())
        );
        assert!(!node.is_done());
        assert_eq!(
            node.handle_response(&destination(), command(Socks5ResponseStatus::Success)),
            Ok(None)
        );
        assert!(node.is_done());
        // Every channel runs it from the beginning
        node.run(&destination());
        assert!(!node.is_done());
        // The server asks for an authentication that was not offered
        let error = node
            .handle_response(&destination(), initial(Authentication::Password))
            .unwrap_err();
        assert_eq!(error, "unexpected authentication method: PASSWORD(2)");
        let error = node
            .handle_response(&destination(), initial(Authentication::Unaccepted))
            .unwrap_err();
        assert_eq!(error, "unexpected authentication method: UNACCEPTED(255)");
        let error = node
            .handle_response(
                &destination(),
                command(Socks5ResponseStatus::HostUnreachable),
            )
            .unwrap_err();
        assert_eq!(error, "status: HOST_UNREACHABLE(4)");
    }

    // RFC 1929 allows any bytes
    #[test]
    fn set_password_takes_any_bytes() {
        let handler = Socks5SendHandler::host("example.com", 80)
            .unwrap()
            .set_password("ünï", vec![0, 0xff])
            .unwrap();
        assert_eq!(
            (handler.username(), handler.password()),
            (Some("ünï".as_bytes()), Some(&[0, 0xff][..]))
        );
    }

    #[test]
    fn set_password() {
        let handler = Socks5SendHandler::host("example.com", 80)
            .unwrap()
            .set_password("ada", "pw")
            .unwrap();
        assert_eq!(
            (
                handler.username(),
                handler.password(),
                handler.authentication()
            ),
            (Some(&b"ada"[..]), Some(&b"pw"[..]), "password")
        );
        let mut node = handler.client.node().clone();
        assert_eq!(
            node.run(&destination()),
            SocksMessage::Socks5InitialRequest {
                methods: vec![Authentication::Missing, Authentication::Password]
            }
        );
        let request = SocksMessage::Socks5PasswordAuthRequest {
            username: b"ada".to_vec(),
            password: Secret::new(b"pw".to_vec()),
        };
        assert_eq!(
            node.handle_response(&destination(), initial(Authentication::Password)),
            Ok(Some(request))
        );
        // A method that was not sent
        let error = node
            .handle_response(&destination(), initial(Authentication::Private(0x80)))
            .unwrap_err();
        assert_eq!(error, "unexpected authentication method: PRIVATE_128(128)");
        // The server may allow unauthenticated access after all
        assert_eq!(
            node.handle_response(&destination(), initial(Authentication::Missing)),
            Ok(connect_request())
        );
        let success = SocksMessage::Socks5PasswordAuthResponse {
            status: authentication::Status::Success,
        };
        assert_eq!(
            node.handle_response(&destination(), success),
            Ok(connect_request())
        );
        let failure = SocksMessage::Socks5PasswordAuthResponse {
            status: authentication::Status::Failure,
        };
        assert_eq!(
            node.handle_response(&destination(), failure).unwrap_err(),
            "status: FAILURE(255)"
        );
    }

    // RFC 1929 has from 1 to 255 bytes in each
    #[test]
    fn empty_credentials_count_as_missing() {
        let handler = Socks5SendHandler::host("example.com", 80)
            .unwrap()
            .set_password("", "")
            .unwrap();
        assert_eq!(
            (
                handler.username(),
                handler.password(),
                handler.authentication()
            ),
            (None, None, "none")
        );
        let error = Socks5SendHandler::host("example.com", 80)
            .unwrap()
            .set_password("ada", "")
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "username and password may not be empty");
        assert!(
            Socks5SendHandler::host("example.com", 80)
                .unwrap()
                .set_password("", "pw")
                .is_err()
        );
    }

    #[test]
    fn set_token() {
        let method = Authentication::Private(0x80);
        let handler = Socks5SendHandler::host("example.com", 80)
            .unwrap()
            .set_token(method, vec![1, 2])
            .unwrap();
        assert_eq!(handler.authentication(), "private");
        let mut node = handler.client.node().clone();
        assert_eq!(
            node.run(&destination()),
            SocksMessage::Socks5InitialRequest {
                methods: vec![Authentication::Missing, method]
            }
        );
        let request = SocksMessage::Socks5PrivateAuthRequest {
            token: Secret::new(vec![1, 2]),
        };
        assert_eq!(
            node.handle_response(&destination(), initial(method)),
            Ok(Some(request))
        );
        // Another private method, which was not sent
        let error = node
            .handle_response(&destination(), initial(Authentication::Private(0x81)))
            .unwrap_err();
        assert_eq!(error, "unexpected authentication method: PRIVATE_129(129)");
        let failure = SocksMessage::Socks5PrivateAuthResponse {
            status: authentication::Status::Failure,
        };
        assert_eq!(
            node.handle_response(&destination(), failure).unwrap_err(),
            "status: FAILURE(255)"
        );
    }

    #[test]
    fn invalid_arguments() {
        let handler = || Socks5SendHandler::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 80)));
        assert!(handler().set_password("a".repeat(256), "a").is_err());
        assert!(handler().set_password("a", "a".repeat(256)).is_err());
        assert!(
            handler()
                .set_password("a".repeat(255), "a".repeat(255))
                .is_ok()
        );
        assert!(
            handler()
                .set_token(Authentication::Password, vec![1])
                .is_err()
        );
        assert!(
            handler()
                .set_token(Authentication::Private(0x80), Vec::new())
                .is_err()
        );
        assert!(
            handler()
                .set_token(Authentication::Private(0x80), vec![0; 256])
                .is_err()
        );
        assert!(Socks5SendHandler::host("a".repeat(256), 80).is_err());
        assert!(Socks5SendHandler::host("a".repeat(255), 80).is_ok());
    }

    #[test]
    fn unexpected_message() {
        let handler = Socks5SendHandler::host("example.com", 80).unwrap();
        let request = SocksMessage::Socks5InitialRequest {
            methods: vec![Authentication::Missing],
        };
        let error = handler
            .client
            .node()
            .clone()
            .handle_response(&destination(), request)
            .unwrap_err();
        assert!(error.starts_with("unexpected message"), "{error}");
    }

    #[test]
    fn timeout() {
        let handler = Socks5SendHandler::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 80)));
        assert_eq!(handler.timeout(), Duration::from_secs(10));
        assert_eq!(
            handler.set_timeout(Duration::ZERO).timeout(),
            Duration::ZERO
        );
    }
}
