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

use crate::entities::{Destination, SocksAddress};
use crate::errors::DecoderError;
use crate::handle::SocksMessageHandler;
use crate::interactions::{Authentication, PrivacyLevel, SecurityContext, authentication, gssapi};
use crate::requests::socket_connection::{
    AddressFilter, Client, LookupClient, MAX_PENDING_SIZE, SocketConnection, SocketManager,
    encrypt, open_connection, remote, reply,
};
use crate::requests::wrapper::{ContextFactory, SharedContext, Wrapper};
use crate::requests::{
    ConnectionStatus, Socks4ResponseStatus, Socks5ResponseStatus, SocksCommandType, SocksMessage,
};
use crate::utils::config::SocketConfig;
use bytes::BytesMut;
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::utils::concurrent::enqueue;
use log::{debug, warn};
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

type PasswordAuthentication = dyn Fn(&[u8], &[u8]) -> bool + Send + Sync;
type TokenVerifier = dyn Fn(&[u8]) -> bool + Send + Sync;

type Channel = BufferedChannel<BytesMut, BytesMut>;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Handler used to run a SOCKS4a and SOCKS5 server.
///
/// Add it as an event listener of a [`SocketManager`](libev::SocketManager) and bind it. It detects the version of
/// each connection, answers the handshake, connects to the destination and then forwards the data both ways. Only
/// the `CONNECT` command is supported.
///
/// SOCKS4a has no password, so once an authentication is set only SOCKS5 clients are accepted.
#[derive(Clone)]
pub struct SocksReceiveHandler {
    authentication: Option<Arc<PasswordAuthentication>>,
    token: Option<(Authentication, Arc<TokenVerifier>)>,
    gssapi: Option<(Arc<ContextFactory>, PrivacyLevel)>,
    address_filter: Option<Arc<AddressFilter>>,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    requester: LookupClient,
    handler: SocksMessageHandler,
    // The request that comes next, `None` while the destination is opened
    status: Option<ConnectionStatus>,
    manager: SocketManager,
    // The GSS-API state of the connection, the bytes of an incomplete protected message wait
    context: Option<SharedContext>,
    wrapper: Option<Wrapper>,
    incomplete: BytesMut,
}

impl Default for SocksReceiveHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SocksReceiveHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocksReceiveHandler")
            .field("authentication", &self.authentication.is_some())
            .field("token", &self.token.as_ref().map(|(method, _)| method))
            .field(
                "gssapi",
                &self.gssapi.as_ref().map(|(_, privacy_level)| privacy_level),
            )
            .field("address_filter", &self.address_filter.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .finish_non_exhaustive()
    }
}

impl SocksReceiveHandler {
    /// Creates a [`SocksReceiveHandler`] with recommended default settings: no authentication, and every destination
    /// is allowed.
    pub fn new() -> Self {
        Self {
            authentication: None,
            token: None,
            gssapi: None,
            address_filter: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: None,
            requester: LookupClient::default(),
            handler: SocksMessageHandler::default(),
            status: Some(ConnectionStatus::InitialRequest),
            manager: SocketManager::default(),
            context: None,
            wrapper: None,
            incomplete: BytesMut::new(),
        }
    }

    /// Sets the username and the password that a client has to send, with username-password authentication. They
    /// may hold any bytes.
    ///
    /// They are compared in constant time. Replaces the function of
    /// [`set_authentication`](Self::set_authentication).
    pub fn set_password(self, username: impl Into<Vec<u8>>, password: impl Into<Vec<u8>>) -> Self {
        let (username, password) = (username.into(), password.into());
        // Not `==`, which stops at the first byte that differs and so tells how many bytes of a wrong password are correct
        self.set_authentication(move |user, pass| same(user, &username) & same(pass, &password))
    }

    /// Sets the function that checks the username and the password of a client. It returns `true` to accept the
    /// client.
    pub fn set_authentication(
        mut self,
        authentication: impl Fn(&[u8], &[u8]) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.authentication = Some(Arc::new(authentication));
        self
    }

    /// Sets the token that a client has to send with the specified private authentication method.
    ///
    /// # Errors
    ///
    /// Returns an error if the method is not private, see [`Authentication::is_private`].
    pub fn set_token(self, method: Authentication, token: impl Into<Vec<u8>>) -> io::Result<Self> {
        let token = token.into();
        self.set_secret(method, move |sent| same(sent, &token))
    }

    /// Sets the private authentication method, and the function that checks the token of a client. It returns `true`
    /// to accept the client.
    ///
    /// # Errors
    ///
    /// Returns an error if the method is not private, see [`Authentication::is_private`].
    pub fn set_secret(
        mut self,
        method: Authentication,
        authentication: impl Fn(&[u8]) -> bool + Send + Sync + 'static,
    ) -> io::Result<Self> {
        if !method.is_private() {
            let message = format!("method must be in 0x80-0xFE: {}", method.code());
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        self.token = Some((method, Arc::new(authentication)));
        Ok(self)
    }

    /// Sets GSS-API authentication, as defined in [RFC 1961](https://www.rfc-editor.org/rfc/rfc1961): the function
    /// that creates the security context of each connection, and the protection level that a client needs at least.
    /// A client that asks for less gets [`Confidentiality`](PrivacyLevel::Confidentiality). Every message after the
    /// handshake is protected with the context.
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
        self.gssapi = Some((Arc::new(context), privacy_level));
        Ok(self)
    }

    /// Sets the function that decides whether the server may connect to an address. It returns `true` to allow
    /// the address. Host names are checked after they are resolved.
    ///
    /// Default: `None` (every address is allowed)
    pub fn set_address_filter(
        mut self,
        filter: impl Fn(&SocketAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.address_filter = Some(Arc::new(filter));
        self
    }

    /// Sets the connect timeout of the connection to the destination, after which the client gets a failure.
    ///
    /// Default: `10` seconds
    pub fn set_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Sets the idle timeout of the connection to the destination, after which it is closed if no data was read or
    /// written.
    ///
    /// Default: `None` (disabled)
    pub fn set_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = Some(idle_timeout);
        self
    }

    fn has_authentication(&self) -> bool {
        self.authentication.is_some() || self.token.is_some() || self.gssapi.is_some()
    }

    fn connect(&self, channel: &Channel, destination: Destination, socks4: bool) {
        let client = channel.thread_channel().clone();
        let pool = channel.socket_manager().socket_pool().clone();
        let wrapper = self.wrapper.clone();
        let connection = SocketConnection {
            client: client.clone(),
            manager: self.manager.clone(),
            socks4,
            destination: destination.clone(),
            wrapper: wrapper.clone(),
        };
        let config = SocketConfig::new(
            self.address_filter.clone(),
            self.connect_timeout,
            self.idle_timeout,
            self.requester.clone(),
        );

        // The destination is opened next to the client, so the handler can read the client in the meantime
        let target = destination.clone();
        let opened = enqueue(async move {
            // If it works, `SocketConnection` answers once its channel is ready, see `SocketConnection::on_ready`
            if let Err(error) = open_connection(&pool, connection, &config).await {
                on_connect_failure(&client, socks4, error, &target, wrapper.as_ref());
            }
        });
        if let Err(error) = opened {
            on_connect_failure(
                channel.thread_channel(),
                socks4,
                error,
                &destination,
                self.wrapper.as_ref(),
            );
        }
    }

    async fn send(&self, channel: &mut Channel, message: SocksMessage) -> io::Result<()> {
        let bytes = encrypt(self.wrapper.as_ref(), self.handler.encode(&message)?)?;
        channel.send_message(bytes).await
    }

    /// The data of the protected messages, or the bytes as they are without GSS-API.
    fn decrypt(&mut self, data: BytesMut) -> io::Result<BytesMut> {
        match &self.wrapper {
            Some(wrapper) => {
                self.incomplete.unsplit(data);
                wrapper.decrypt(&mut self.incomplete)
            }
            None => Ok(data),
        }
    }

    async fn handle(
        &mut self,
        channel: &mut Channel,
        client: &str,
        request: SocksMessage,
    ) -> io::Result<()> {
        match request {
            SocksMessage::Socks4CommandRequest {
                command_type,
                address,
                port,
                ..
            } => {
                self.socks4_command_request(channel, client, command_type, address, port)
                    .await?
            }
            SocksMessage::Socks5InitialRequest { methods } => {
                self.socks5_initial_request(channel, client, &methods)
                    .await?
            }
            SocksMessage::Socks5PasswordAuthRequest { username, password } => {
                self.socks5_password_auth_request(
                    channel,
                    client,
                    &username,
                    password.expose_secret(),
                )
                .await?
            }
            SocksMessage::Socks5PrivateAuthRequest { token } => {
                self.socks5_private_auth_request(channel, client, token.expose_secret())
                    .await?
            }
            SocksMessage::Socks5GssapiMessage {
                message_type,
                token,
            } => {
                self.socks5_gssapi_message(channel, client, message_type, &token)
                    .await?
            }
            SocksMessage::Socks5CommandRequest {
                command_type,
                address,
                port,
            } => {
                self.socks5_command_request(channel, client, command_type, address, port)
                    .await?
            }
            other => on_unknown_message(channel, client, &other),
        }
        Ok(())
    }

    async fn socks4_command_request(
        &mut self,
        channel: &mut Channel,
        client: &str,
        command_type: SocksCommandType,
        address: SocksAddress,
        port: u16,
    ) -> io::Result<()> {
        // SOCKS4 has no password and cannot be allowed when one is required
        if command_type == SocksCommandType::Connect && !self.has_authentication() {
            let destination = Destination { address, port };
            debug!("{client} socks4 CONNECT {destination}");
            self.connect(channel, destination, true);
            return Ok(());
        } else if self.has_authentication() {
            warn!("{client} socks4 cannot be used, the server requires authentication");
        } else {
            warn!("{client} socks4 command {command_type} is not supported");
        }
        let status = Socks4ResponseStatus::RejectedOrFailed;
        self.send(
            channel,
            SocksMessage::Socks4CommandResponse {
                status,
                address: Ipv4Addr::UNSPECIFIED,
                port: 0,
            },
        )
        .await?;
        channel.close();
        Ok(())
    }

    async fn socks5_initial_request(
        &mut self,
        channel: &mut Channel,
        client: &str,
        methods: &[Authentication],
    ) -> io::Result<()> {
        let mut method = match (&self.gssapi, &self.authentication, &self.token) {
            (Some(_), _, _) if methods.contains(&Authentication::Gssapi) => Authentication::Gssapi,
            (_, Some(_), _) if methods.contains(&Authentication::Password) => {
                Authentication::Password
            }
            (_, _, Some((private, _))) if methods.contains(private) => *private,
            (None, None, None) if methods.contains(&Authentication::Missing) => {
                Authentication::Missing
            }
            _ => Authentication::Unaccepted,
        };
        if let (Authentication::Gssapi, Some((context, _))) = (method, &self.gssapi) {
            match context() {
                Ok(context) => self.context = Some(SharedContext::new(context)),
                Err(error) => {
                    warn!("{client} socks5 failed to create the GSS-API context: {error}");
                    method = Authentication::Unaccepted;
                }
            }
        }
        if method == Authentication::Unaccepted {
            warn!(
                "{client} socks5 has no authentication method that the server accepts: {methods:?}"
            );
        } else {
            debug!("{client} socks5 authentication method {method}");
        }
        self.send(channel, SocksMessage::Socks5InitialResponse { method })
            .await?;
        self.status = match method {
            Authentication::Missing => Some(ConnectionStatus::Socks5CommandRequest),
            Authentication::Password => Some(ConnectionStatus::Socks5PasswordAuthRequest),
            Authentication::Gssapi => Some(ConnectionStatus::Socks5GssapiMessage),
            method if method.is_private() => Some(ConnectionStatus::Socks5PrivateAuthRequest),
            _ => {
                channel.close();
                None
            }
        };
        Ok(())
    }

    async fn socks5_password_auth_request(
        &mut self,
        channel: &mut Channel,
        client: &str,
        username: &[u8],
        password: &[u8],
    ) -> io::Result<()> {
        let allowed = self
            .authentication
            .as_ref()
            .is_some_and(|authenticate| authenticate(username, password));
        let response = |status| SocksMessage::Socks5PasswordAuthResponse { status };
        self.authenticated(channel, client, "password", allowed, response)
            .await
    }

    async fn socks5_private_auth_request(
        &mut self,
        channel: &mut Channel,
        client: &str,
        token: &[u8],
    ) -> io::Result<()> {
        let allowed = self
            .token
            .as_ref()
            .is_some_and(|(_, authenticate)| authenticate(token));
        let response = |status| SocksMessage::Socks5PrivateAuthResponse { status };
        self.authenticated(channel, client, "private", allowed, response)
            .await
    }

    async fn socks5_gssapi_message(
        &mut self,
        channel: &mut Channel,
        client: &str,
        message_type: gssapi::MessageType,
        token: &[u8],
    ) -> io::Result<()> {
        let (Some(context), Some((_, required))) = (self.context.clone(), self.gssapi.clone())
        else {
            return self
                .reject(
                    channel,
                    client,
                    &format!("got unexpected GSS-API message {message_type}"),
                )
                .await;
        };
        let established = context.lock().is_ready();
        match message_type {
            gssapi::MessageType::Authentication if !established => {
                let output = context.lock().process(Some(token));
                match output {
                    Ok(output) => {
                        if let Some(token) = output {
                            self.send(
                                channel,
                                SocksMessage::Socks5GssapiMessage {
                                    message_type,
                                    token,
                                },
                            )
                            .await?;
                        }
                        self.status = Some(ConnectionStatus::Socks5GssapiMessage);
                        Ok(())
                    }
                    Err(error) => self.reject(channel, client, &error.to_string()).await,
                }
            }
            gssapi::MessageType::Protection if established => {
                let requested = match context.privacy_level(token) {
                    Ok(PrivacyLevel::Unknown(code)) => {
                        return self
                            .reject(
                                channel,
                                client,
                                &format!("protection level {code} is not supported"),
                            )
                            .await;
                    }
                    Ok(requested) => requested,
                    Err(error) => return self.reject(channel, client, &error.to_string()).await,
                };
                // The server may ask for more protection than the client
                let chosen = match requested.is_encrypted() || required == PrivacyLevel::Integrity {
                    true => requested,
                    false => PrivacyLevel::Confidentiality,
                };
                let message = match context.encode_privacy_level(chosen) {
                    Ok(message) => message,
                    Err(error) => return self.reject(channel, client, &error.to_string()).await,
                };
                self.send(channel, message).await?;
                // The bytes after the protection level are protected
                let wrapper = Wrapper::new(context, chosen);
                self.incomplete.unsplit(self.handler.take_remaining());
                match wrapper.decrypt(&mut self.incomplete) {
                    Ok(data) => self.handler.receive(data),
                    Err(error) => {
                        warn!(
                            "{client} socks5 got a message that is not protected, closing: {error}"
                        );
                        channel.close();
                        return Ok(());
                    }
                }
                self.wrapper = Some(wrapper);
                debug!(
                    "{client} socks5 GSS-API authentication succeeded, protection level {chosen}"
                );
                self.status = Some(ConnectionStatus::Socks5CommandRequest);
                Ok(())
            }
            gssapi::MessageType::Abort => {
                warn!("{client} socks5 GSS-API authentication was aborted by the client");
                channel.close();
                Ok(())
            }
            message_type => {
                self.reject(
                    channel,
                    client,
                    &format!("got unexpected GSS-API message {message_type}"),
                )
                .await
            }
        }
    }

    /// Refuses a GSS-API authentication and closes the channel.
    async fn reject(&mut self, channel: &mut Channel, client: &str, cause: &str) -> io::Result<()> {
        warn!("{client} socks5 GSS-API authentication failed: {cause}");
        let message = SocksMessage::Socks5GssapiMessage {
            message_type: gssapi::MessageType::Abort,
            token: Vec::new(),
        };
        self.send(channel, message).await?;
        channel.close();
        Ok(())
    }

    async fn socks5_command_request(
        &mut self,
        channel: &mut Channel,
        client: &str,
        command_type: SocksCommandType,
        address: SocksAddress,
        port: u16,
    ) -> io::Result<()> {
        if command_type == SocksCommandType::Connect {
            let destination = Destination { address, port };
            debug!("{client} socks5 CONNECT {destination}");
            self.connect(channel, destination, false);
            return Ok(());
        }
        warn!("{client} socks5 command {command_type} is not supported");
        let status = Socks5ResponseStatus::CommandUnsupported;
        let address = SocksAddress::Ipv4(Ipv4Addr::UNSPECIFIED);
        self.send(
            channel,
            SocksMessage::Socks5CommandResponse {
                status,
                address,
                port: 0,
            },
        )
        .await?;
        channel.close();
        Ok(())
    }

    /// Answers a password or a private authentication, and closes the channel if it failed.
    async fn authenticated(
        &mut self,
        channel: &mut Channel,
        client: &str,
        method: &str,
        allowed: bool,
        response: fn(authentication::Status) -> SocksMessage,
    ) -> io::Result<()> {
        let status = if allowed {
            debug!("{client} socks5 {method} authentication succeeded");
            authentication::Status::Success
        } else {
            warn!("{client} socks5 {method} authentication failed");
            authentication::Status::Failure
        };
        self.send(channel, response(status)).await?;
        if allowed {
            self.status = Some(ConnectionStatus::Socks5CommandRequest);
        } else {
            channel.close();
        }
        Ok(())
    }

    async fn handle_error(
        &mut self,
        channel: &mut Channel,
        client: &str,
        status: ConnectionStatus,
        cause: DecoderError,
    ) -> io::Result<()> {
        if status == ConnectionStatus::Socks5CommandRequest {
            // A request for a connection that cannot be read: answer it with what is wrong
            warn!("{client} socks5 failed to decode the command request: {cause}");
            let response = match cause {
                DecoderError::UnsupportedAddressType { .. } => {
                    Socks5ResponseStatus::AddressUnsupported
                }
                _ => Socks5ResponseStatus::Failure,
            };
            let address = SocksAddress::Ipv4(Ipv4Addr::UNSPECIFIED);
            self.send(
                channel,
                SocksMessage::Socks5CommandResponse {
                    status: response,
                    address,
                    port: 0,
                },
            )
            .await?;
        } else {
            // The client does not speak SOCKS
            warn!("{client} failed to decode {status:?}, closing: {cause}");
        }
        channel.close();
        Ok(())
    }
}

impl EventListener<BytesMut, BytesMut> for SocksReceiveHandler {}

impl ListenerAdapter<BytesMut, BytesMut> for SocksReceiveHandler {
    async fn on_ready(&mut self, _channel: &mut Channel) -> io::Result<()> {
        // Every channel gets its own copy of the handler, so each copy needs a manager of its own
        self.manager = SocketManager::default();
        Ok(())
    }

    async fn on_message_received(
        &mut self,
        channel: &mut Channel,
        data: BytesMut,
    ) -> io::Result<()> {
        let mut data = match self.decrypt(data) {
            Ok(data) => data,
            Err(error) => {
                warn!(
                    "{} socks5 got a message that is not protected, closing: {error}",
                    remote(channel.thread_channel())
                );
                channel.close();
                return Ok(());
            }
        };
        if self.status.is_some() {
            let client = remote(channel.thread_channel());
            self.handler.receive(data);
            while let Some(status) = self.status {
                match self.handler.decode(status) {
                    Ok(None) => return Ok(()),
                    Ok(Some(request)) => {
                        self.status = None;
                        self.handle(channel, &client, request).await?;
                    }
                    Err(cause) => {
                        self.status = None;
                        return self.handle_error(channel, &client, status, cause).await;
                    }
                }
            }
            // What the client sent after its request
            data = self.handler.take_remaining();
            if data.is_empty() {
                return Ok(());
            }
        }
        if data.is_empty() {
            return Ok(());
        }
        if !self.manager.send(data) {
            warn!(
                "{} sent more than {MAX_PENDING_SIZE} bytes before the destination was connected, closing",
                remote(channel.thread_channel())
            );
            channel.close();
        }
        Ok(())
    }

    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        if let Some(destination) = self.manager.close_connection() {
            destination.close().ok();
        }
        channel.on_channel_disconnect();
        Ok(())
    }

    async fn on_channel_update_slowmode(&mut self, channel: &mut Channel) -> io::Result<()> {
        if let Some(destination) = self.manager.connected_channel() {
            destination.set_self_deafened(channel.is_locked()).ok();
        }
        channel.on_channel_update_slowmode();
        Ok(())
    }

    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

// Debug of a message does not show passwords and tokens
fn on_unknown_message(channel: &mut Channel, client: &str, message: &SocksMessage) {
    warn!("{client} got unexpected message {message:?}, closing");
    channel.close();
}

fn on_connect_failure(
    client: &Client,
    socks4: bool,
    error: io::Error,
    destination: &Destination,
    wrapper: Option<&Wrapper>,
) {
    warn!(
        "{} failed to connect to {destination}: {error}",
        remote(client)
    );
    reply(client, socks4, Err(error), destination, wrapper);
}

fn same(first: &[u8], second: &[u8]) -> bool {
    first.len() == second.len()
        && first
            .iter()
            .zip(second)
            .fold(0, |different, (a, b)| different | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_bytes() {
        assert!(same(b"", b""));
        assert!(same(b"secret", b"secret"));
        assert!(!same(b"secret", b"secreT"));
        assert!(!same(b"secret", b"secrets"));
        assert!(!same(b"", b"a"));
    }

    #[test]
    fn settings() {
        let handler = SocksReceiveHandler::new();
        assert_eq!(
            (handler.connect_timeout, handler.idle_timeout),
            (Duration::from_secs(10), None)
        );
        assert!(!handler.has_authentication() && handler.address_filter.is_none());
        let handler = handler
            .set_password("ada", "pw")
            .set_address_filter(|address| address.ip().is_loopback())
            .set_connect_timeout(Duration::from_secs(1))
            .set_idle_timeout(Duration::from_secs(2));
        assert!(handler.has_authentication());
        let authenticate = handler.authentication.as_ref().unwrap();
        assert!(
            authenticate(b"ada", b"pw")
                && !authenticate(b"ada", b"bad")
                && !authenticate(b"eve", b"pw")
        );
        let allowed = handler.address_filter.as_ref().unwrap();
        assert!(
            allowed(&SocketAddr::from(([127, 0, 0, 1], 80)))
                && !allowed(&SocketAddr::from(([10, 0, 0, 1], 80)))
        );
        assert_eq!(
            (handler.connect_timeout, handler.idle_timeout),
            (Duration::from_secs(1), Some(Duration::from_secs(2)))
        );
        assert_eq!(
            format!("{handler:?}"),
            "SocksReceiveHandler { authentication: true, token: None, gssapi: None, address_filter: true, \
             connect_timeout: 1s, idle_timeout: Some(2s), .. }"
        );
    }

    #[test]
    fn set_token() {
        let method = Authentication::Private(0x80);
        let handler = SocksReceiveHandler::new()
            .set_token(method, b"token".to_vec())
            .unwrap();
        assert!(handler.has_authentication() && handler.authentication.is_none());
        let (private, authenticate) = handler.token.as_ref().unwrap();
        assert_eq!(*private, method);
        assert!(
            authenticate(b"token")
                && !authenticate(b"tokeN")
                && !authenticate(b"")
                && !authenticate(b"tokens")
        );
        assert!(format!("{handler:?}").contains("token: Some(Private(128))"));
        // Only the private methods can be used
        for method in [
            Authentication::Missing,
            Authentication::Password,
            Authentication::Unaccepted,
            Authentication::Unknown(0x7f),
        ] {
            assert!(
                SocksReceiveHandler::new()
                    .set_secret(method, |_| true)
                    .is_err(),
                "{method}"
            );
        }
    }
}
