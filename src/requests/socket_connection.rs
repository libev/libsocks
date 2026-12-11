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
use crate::requests::wrapper::Wrapper;
use crate::requests::{Socks4ResponseStatus, Socks5ResponseStatus, SocksMessage};
use crate::utils::config::SocketConfig;
use bytes::BytesMut;
use libev::DefaultSocketManagerBuilder;
use libev::entities::channel::concrete::ThreadChannel;
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::utils::concurrent::ScheduledThreadPoolExecutor;
// The lookups are actions of libudp
use libudp::requests::sockactions::SocketAction as _;
use libudp_dns::{DefaultOriginManagerBuilder, LookupAction, OriginManager};
use log::debug;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

pub(crate) type Client = ThreadChannel<BytesMut, BytesMut>;

pub(crate) type Socket = ThreadChannel<BytesMut, BytesMut>;

type Channel = BufferedChannel<BytesMut, BytesMut>;

pub(crate) type AddressFilter = dyn Fn(&SocketAddr) -> bool + Send + Sync;

pub(crate) const MAX_PENDING_SIZE: usize = 1 << 16;

type Lookup = LookupAction<Vec<IpAddr>>;

/// Resolves the host names, shared by all channels and created when the first host has to be resolved
#[derive(Clone, Default)]
pub(crate) struct LookupClient {
    manager: Arc<OnceLock<Origin>>,
}

impl LookupClient {
    fn retrieve_all_by_name(&self, host: &str) -> io::Result<Lookup> {
        if let Some(origin) = self.manager.get() {
            return Ok(origin.manager.retrieve_all_by_name(host));
        }
        // The first two lookups at the same time may both build one, the second one is dropped
        let origin = Origin {
            manager: DefaultOriginManagerBuilder::new().build()?,
        };
        Ok(self
            .manager
            .get_or_init(|| origin)
            .manager
            .retrieve_all_by_name(host))
    }
}

/// Shuts the manager down when the last channel drops it, as the manager does not stop its threads on its own
struct Origin {
    manager: OriginManager,
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.manager.shutdown_now();
    }
}

#[derive(Default)]
struct State {
    destination: Option<Socket>,
    // The bytes that the client sent before the destination was connected
    pending: BytesMut,
}

#[derive(Clone, Default)]
pub(crate) struct SocketManager {
    state: Arc<Mutex<State>>,
}

impl SocketManager {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends the bytes that waited for the destination first, under the lock, so nothing can come before them.
    pub(crate) fn open_connection(&self, destination: Socket) {
        let mut state = self.lock();
        if !state.pending.is_empty() {
            destination
                .send_message(state.pending.split())
                .queue(|_| (), |_| ());
        }
        state.destination = Some(destination);
    }

    /// Sends the bytes to the destination, or keeps them until it is connected. Returns `false` if too many bytes wait.
    pub(crate) fn send(&self, data: BytesMut) -> bool {
        let mut state = self.lock();
        match &state.destination {
            Some(destination) => {
                destination.send_message(data).queue(|_| (), |_| ());
                true
            }
            None => {
                state.pending.unsplit(data);
                state.pending.len() <= MAX_PENDING_SIZE
            }
        }
    }

    pub(crate) fn connected_channel(&self) -> Option<Socket> {
        self.lock().destination.clone()
    }

    /// Takes the channel to the destination, the caller closes it.
    pub(crate) fn close_connection(&self) -> Option<Socket> {
        self.lock().destination.take()
    }
}

#[derive(Clone)]
pub(crate) struct SocketConnection {
    pub(crate) client: Client,
    pub(crate) manager: SocketManager,
    pub(crate) socks4: bool,
    pub(crate) destination: Destination,
    // GSS-API protects what the client gets
    pub(crate) wrapper: Option<Wrapper>,
}

impl EventListener<BytesMut, BytesMut> for SocketConnection {}

impl ListenerAdapter<BytesMut, BytesMut> for SocketConnection {
    async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        // The client may send data as soon as it has the answer
        self.manager
            .open_connection(channel.thread_channel().clone());
        debug!(
            "{} connected to {}",
            address(&self.client),
            self.destination
        );
        // BND.ADDR and BND.PORT are the address of the server's socket to the destination
        let bound = channel
            .local_address()
            .unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        reply(&self.client, self.socks4, Ok(bound), self.wrapper.as_ref());
        Ok(())
    }

    async fn on_message_received(
        &mut self,
        channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        match encrypt(self.wrapper.as_ref(), message) {
            Ok(message) => self.client.send_message(message).queue(|_| (), |_| ()),
            Err(error) => {
                debug!(
                    "{} failed to protect the data of {}: {error}",
                    address(&self.client),
                    self.destination
                );
                self.client.close().ok();
                channel.close();
            }
        }
        Ok(())
    }

    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.client.close().ok();
        channel.on_channel_disconnect();
        Ok(())
    }

    async fn on_channel_update_slowmode(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.client.set_self_deafened(channel.is_locked()).ok();
        channel.on_channel_update_slowmode();
        Ok(())
    }

    async fn on_channel_timeout(&mut self, channel: &mut Channel) -> io::Result<()> {
        debug!(
            "{} closing the connection to {} due to idle timeout",
            address(&self.client),
            self.destination
        );
        channel.close();
        Ok(())
    }

    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

pub(crate) fn address(channel: &Client) -> String {
    channel
        .remote_address()
        .map_or_else(|| String::from("?"), |address| address.to_string())
}

pub(crate) async fn open_connection(
    pool: &ScheduledThreadPoolExecutor,
    connection: SocketConnection,
    config: &SocketConfig,
) -> io::Result<()> {
    let destination = connection.destination.clone();
    let pool = pool
        .shard_id(&connection.client)
        .and_then(|id| pool.shard_by_id(id))
        .unwrap_or_else(|| pool.clone());
    // A connect timeout, and the keep alive of the socket
    let builder = DefaultSocketManagerBuilder::new()
        .set_socket_pool(pool)
        .set_connect_timeout(config.connect_timeout())
        .set_keep_alive_enabled(true);
    let builder = match config.idle_timeout() {
        Some(idle_timeout) => builder.set_afk_timeout(idle_timeout),
        None => builder,
    };
    let manager = builder.add_event_listener(connection).build()?;
    let ips = match &destination.address {
        SocksAddress::Ipv4(ip) => vec![IpAddr::V4(*ip)],
        SocksAddress::Ipv6(ip) => vec![IpAddr::V6(*ip)],
        SocksAddress::Host(host) => {
            config
                .requester()
                .retrieve_all_by_name(host)?
                .submit()
                .await?
        }
    };
    let addresses = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, destination.port));
    connect(&manager, addresses, config.address_filter().as_deref()).await
}

async fn connect(
    manager: &libev::SocketManager,
    addresses: impl Iterator<Item = SocketAddr>,
    filter: Option<&AddressFilter>,
) -> io::Result<()> {
    let mut error = None;
    let mut denied = false;
    let mut tried = false;
    for address in addresses {
        if filter.is_some_and(|allowed| !allowed(&address)) {
            denied = true;
            continue;
        }
        tried = true;
        match manager.connect(address)?.await {
            Ok(()) => return Ok(()),
            Err(failure) => error = Some(failure),
        }
    }
    if denied && !tried {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the destination is not allowed",
        ));
    }
    Err(error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "could not resolve the host")
    }))
}

/// The data as it is without GSS-API, or protected in messages.
pub(crate) fn encrypt(wrapper: Option<&Wrapper>, data: BytesMut) -> io::Result<BytesMut> {
    match wrapper {
        Some(wrapper) => wrapper.encrypt(&data),
        None => Ok(data),
    }
}

pub(crate) fn reply(
    client: &Client,
    socks4: bool,
    result: io::Result<SocketAddr>,
    wrapper: Option<&Wrapper>,
) {
    let message = if socks4 {
        let status = if result.is_ok() {
            Socks4ResponseStatus::Success
        } else {
            Socks4ResponseStatus::RejectedOrFailed
        };
        SocksMessage::Socks4CommandResponse {
            status,
            address: Ipv4Addr::UNSPECIFIED,
            port: 0,
        }
    } else {
        match &result {
            Ok(bound) => SocksMessage::Socks5CommandResponse {
                status: Socks5ResponseStatus::Success,
                address: match bound.ip() {
                    IpAddr::V4(ip) => SocksAddress::Ipv4(ip),
                    IpAddr::V6(ip) => SocksAddress::Ipv6(ip),
                },
                port: bound.port(),
            },
            Err(error) => {
                let status = match error.kind() {
                    io::ErrorKind::PermissionDenied => Socks5ResponseStatus::Forbidden,
                    io::ErrorKind::ConnectionRefused => Socks5ResponseStatus::ConnectionRefused,
                    io::ErrorKind::HostUnreachable => Socks5ResponseStatus::HostUnreachable,
                    io::ErrorKind::NetworkUnreachable => Socks5ResponseStatus::NetworkUnreachable,
                    _ => Socks5ResponseStatus::Failure,
                };
                // The client does not read the address of a failure
                SocksMessage::Socks5CommandResponse {
                    status,
                    address: SocksAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
                    port: 0,
                }
            }
        }
    };
    let sent = crate::handle::encode(&message)
        .and_then(|bytes| encrypt(wrapper, bytes))
        .map(|bytes| client.send_message(bytes).queue(|_| (), |_| ()));
    if result.is_err() || sent.is_err() {
        client.close().ok();
    }
}
