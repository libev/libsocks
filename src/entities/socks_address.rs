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

use crate::entities::AddressType;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The address of a SOCKS request or response: an IPv4 address, a host name or an IPv6 address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SocksAddress {
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// A host name, which the server resolves.
    Host(String),
    /// An IPv6 address.
    Ipv6(Ipv6Addr),
}

impl From<IpAddr> for SocksAddress {
    fn from(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(address) => Self::Ipv4(address),
            IpAddr::V6(address) => Self::Ipv6(address),
        }
    }
}

impl fmt::Display for SocksAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(address) => address.fmt(f),
            Self::Host(host) => host.fmt(f),
            Self::Ipv6(address) => address.fmt(f),
        }
    }
}

impl SocksAddress {
    /// Returns the type of this address.
    pub fn address_type(&self) -> AddressType {
        match self {
            Self::Ipv4(_) => AddressType::Ipv4,
            Self::Host(_) => AddressType::Host,
            Self::Ipv6(_) => AddressType::Ipv6,
        }
    }
}
