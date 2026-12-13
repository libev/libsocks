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

use std::fmt;

/// The type of address in a SOCKS5 command request and response.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressType {
    /// An IPv4 address.
    Ipv4 = 0x01,
    /// A host name.
    Host = 0x03,
    /// An IPv6 address.
    Ipv6 = 0x04,
    /// A type that is not defined by the protocol, with its code.
    Unknown(u8),
}

impl AddressType {
    /// Returns the type that corresponds to the specified code, as defined in the protocol specification.
    pub fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::Ipv4,
            0x03 => Self::Host,
            0x04 => Self::Ipv6,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code of this type, as defined in the protocol specification.
    pub fn code(self) -> u8 {
        match self {
            Self::Ipv4 => 0x01,
            Self::Host => 0x03,
            Self::Ipv6 => 0x04,
            Self::Unknown(code) => code,
        }
    }
}

impl fmt::Display for AddressType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Ipv4 => "IPV4",
            Self::Host => "HOST",
            Self::Ipv6 => "IPV6",
            Self::Unknown(_) => "UNKNOWN",
        };
        write!(f, "{name}({})", self.code())
    }
}
