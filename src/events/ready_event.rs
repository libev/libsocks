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
use libev::events::GenericEvent;
use std::net::SocketAddr;

/// Indicates a successful connection attempt to the destination via the server. Fired right before
/// [`on_ready`](libev::hooks::ListenerAdapter::on_ready) of the next listeners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadyEvent {
    version: &'static str,
    authentication: &'static str,
    remote_address: Option<SocketAddr>,
    destination: Destination,
}

impl ReadyEvent {
    pub(crate) fn new(
        version: &'static str,
        authentication: &'static str,
        remote_address: Option<SocketAddr>,
        destination: Destination,
    ) -> Self {
        Self {
            version,
            authentication,
            remote_address,
            destination,
        }
    }

    /// Returns the name of the proxy protocol in use, `socks4` or `socks5`.
    pub fn version(&self) -> &'static str {
        self.version
    }

    /// Returns the name of the authentication scheme in use: `none`, `username`, `password` or `private`.
    pub fn authentication(&self) -> &'static str {
        self.authentication
    }

    /// Returns the address of the server.
    pub fn remote_address(&self) -> Option<SocketAddr> {
        self.remote_address
    }

    /// Returns the address of the destination.
    pub fn destination(&self) -> &Destination {
        &self.destination
    }
}

impl GenericEvent for ReadyEvent {}
