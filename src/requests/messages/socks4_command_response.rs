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

use crate::requests::Socks4ResponseStatus;
use std::net::Ipv4Addr;

/// A SOCKS4a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks4CommandResponse {
    pub(crate) status: Socks4ResponseStatus,
    pub(crate) address: Ipv4Addr,
    pub(crate) port: u16,
}

impl Socks4CommandResponse {
    /// Returns the status of this response.
    pub fn status(&self) -> Socks4ResponseStatus {
        self.status
    }

    /// Returns the `DSTIP` field of this response.
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Returns the `DSTPORT` field of this response.
    pub fn port(&self) -> u16 {
        self.port
    }
}
