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
use crate::errors::SocketConnectError;
use crate::events::{ErrorEvent, ReadyEvent};
use crate::handle::SocksMessageHandler;
use crate::interactions::ConnectNode;
use crate::requests::wrapper::Wrapper;
use crate::requests::{ConnectionStatus, SocksMessage};
use bytes::BytesMut;
use libev::entities::channel::middleman::BufferedChannel;
use libev::requests::sockactions::SocketAction;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(crate) type Channel = BufferedChannel<BytesMut, BytesMut>;

pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Connecting,
    Connected,
    Failed,
}

#[derive(Clone, Debug)]
pub(crate) struct SocketClient<N> {
    node: N,
    destination: Destination,
    timeout: Duration,
    status: Status,
    handler: SocksMessageHandler,
    // The response to the last request that was sent
    expected: Option<ConnectionStatus>,
    pending: Vec<BytesMut>,
    // Protects the messages once GSS-API has agreed on a protection level, the bytes of an incomplete message wait
    wrapper: Option<Wrapper>,
    incomplete: BytesMut,
    // Shared with the timer of the channel. Every channel gets its own copy of the handler, so these are replaced in `on_ready`
    done: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
}

impl<N: ConnectNode> SocketClient<N> {
    pub(crate) fn new(node: N, destination: Destination) -> Self {
        Self {
            node,
            destination,
            timeout: DEFAULT_TIMEOUT,
            status: Status::Connecting,
            handler: SocksMessageHandler::default(),
            expected: None,
            pending: Vec::new(),
            wrapper: None,
            incomplete: BytesMut::new(),
            done: Arc::default(),
            timed_out: Arc::default(),
        }
    }

    pub(crate) fn node(&self) -> &N {
        &self.node
    }

    pub(crate) fn node_mut(&mut self) -> &mut N {
        &mut self.node
    }

    pub(crate) fn destination(&self) -> &Destination {
        &self.destination
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    pub(crate) fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.status = Status::Connecting;
        self.handler = SocksMessageHandler::default();
        self.wrapper = None;
        self.incomplete = BytesMut::new();
        self.done = Arc::default();
        self.timed_out = Arc::default();
        if !self.timeout.is_zero() {
            let (done, timed_out) = (Arc::clone(&self.done), Arc::clone(&self.timed_out));
            let thread_channel = channel.thread_channel().clone();
            let timer = move || {
                if !done.load(Ordering::Acquire) {
                    timed_out.store(true, Ordering::Release);
                    thread_channel.close().ok();
                }
            };
            channel
                .socket_manager()
                .worker_pool()
                .provide()
                .schedule(self.timeout, timer)
                .ok();
        }
        let initial = self.node.run(&self.destination);
        self.send(channel, initial);
        Ok(())
    }

    pub(crate) fn on_message_received(
        &mut self,
        channel: &mut Channel,
        data: BytesMut,
    ) -> io::Result<()> {
        match (self.status, self.decrypt(data)) {
            (Status::Failed, _) => {}
            // Received a message after the connection has been established; pass through
            (Status::Connected, Ok(data)) => {
                if !data.is_empty() {
                    channel.on_message_received(data);
                }
            }
            (Status::Connected, Err(_)) => channel.close(),
            (Status::Connecting, Ok(data)) => {
                self.handler.receive(data);
                self.handle_response(channel);
            }
            (Status::Connecting, Err(error)) => self.on_failure(channel, &error.to_string(), true),
        }
        Ok(())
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

    fn encrypt(&self, data: BytesMut) -> io::Result<BytesMut> {
        match &self.wrapper {
            Some(wrapper) => wrapper.encrypt(&data),
            None => Ok(data),
        }
    }

    // The messages after the protection level are protected, also the bytes that came with it
    fn enable_wrapper(&mut self) -> io::Result<()> {
        if self.wrapper.is_some() {
            return Ok(());
        }
        if let Some(wrapper) = self.node.wrapper() {
            self.incomplete.unsplit(self.handler.take_remaining());
            self.handler.receive(wrapper.decrypt(&mut self.incomplete)?);
            self.wrapper = Some(wrapper);
        }
        Ok(())
    }

    fn handle_response(&mut self, channel: &mut Channel) {
        while self.status == Status::Connecting {
            let Some(expected) = self.expected else {
                return;
            };
            let next = match self.handler.decode(expected) {
                Ok(None) => return,
                Ok(Some(response)) => self.node.handle_response(&self.destination, response),
                Err(cause) => Err(format!("failed to decode the response: {cause}")),
            };
            match next {
                Ok(_) if self.node.is_done() => self.on_success(channel),
                Ok(Some(request)) => match self.enable_wrapper() {
                    Ok(()) => self.send(channel, request),
                    Err(error) => self.on_failure(channel, &error.to_string(), true),
                },
                Ok(None) => {
                    self.on_failure(channel, "the handshake stopped before it was done", true)
                }
                Err(reason) => self.on_failure(channel, &reason, true),
            }
        }
    }

    pub(crate) fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        if self.status == Status::Connecting {
            // Disconnected before connected to the destination
            let reason = if self.timed_out.load(Ordering::Acquire) {
                "timeout"
            } else {
                "disconnected"
            };
            self.on_failure(channel, reason, false);
        }
        channel.on_channel_disconnect();
        Ok(())
    }

    pub(crate) fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        match self.status {
            Status::Connecting => {
                self.pending.push(message);
                Ok(())
            }
            Status::Connected => channel.write(self.encrypt(message)?),
            Status::Failed => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    fn send(&mut self, channel: &mut Channel, message: SocksMessage) {
        let mut next = Some(message);
        while let Some(message) = next.take() {
            self.expected = match &message {
                SocksMessage::Socks4CommandRequest { .. } => {
                    Some(ConnectionStatus::Socks4CommandResponse)
                }
                SocksMessage::Socks5InitialRequest { .. } => {
                    Some(ConnectionStatus::Socks5InitialResponse)
                }
                SocksMessage::Socks5PasswordAuthRequest { .. } => {
                    Some(ConnectionStatus::Socks5PasswordAuthResponse)
                }
                SocksMessage::Socks5PrivateAuthRequest { .. } => {
                    Some(ConnectionStatus::Socks5PrivateAuthResponse)
                }
                SocksMessage::Socks5GssapiMessage { .. } => {
                    Some(ConnectionStatus::Socks5GssapiMessage)
                }
                SocksMessage::Socks5CommandRequest { .. } => {
                    Some(ConnectionStatus::Socks5CommandResponse)
                }
                _ => None,
            };
            let sent = self
                .handler
                .encode(&message)
                .and_then(|bytes| self.encrypt(bytes))
                .and_then(|bytes| channel.send_message(bytes).complete());
            if let Err(error) = sent {
                self.on_failure(channel, &error.to_string(), true);
                return;
            }
            next = self.node.next_packet();
        }
    }

    fn on_success(&mut self, channel: &mut Channel) {
        self.status = Status::Connected;
        self.done.store(true, Ordering::Release);
        let event = ReadyEvent::new(
            self.node.version(),
            self.node.authentication(),
            channel.remote_address(),
            self.destination.clone(),
        );
        channel.on_generic_event(Box::new(event));
        for data in std::mem::take(&mut self.pending) {
            if self
                .encrypt(data)
                .and_then(|data| channel.send_message(data).complete())
                .is_err()
            {
                break;
            }
        }
        channel.on_ready();
        // The server may send data in the same packet as its last response; pass it through
        if self.handler.has_remaining() {
            channel.on_message_received(self.handler.take_remaining());
        }
    }

    fn on_failure(&mut self, channel: &mut Channel, reason: &str, close: bool) {
        self.status = Status::Failed;
        self.done.store(true, Ordering::Release);
        self.pending.clear();
        let error = SocketConnectError::new(self.error_message(channel, reason));
        channel.on_generic_event(Box::new(ErrorEvent::new(error)));
        if close {
            channel.close();
        }
    }

    fn error_message(&self, channel: &Channel, reason: &str) -> String {
        let proxy = channel
            .remote_address()
            .map_or_else(|| String::from("?"), |address| address.to_string());
        let mut message = format!(
            "{}, {}, {} => {}",
            self.node.version(),
            self.node.authentication(),
            proxy,
            self.destination
        );
        if !reason.is_empty() {
            message.push_str(", ");
            message.push_str(reason);
        }
        message
    }
}
