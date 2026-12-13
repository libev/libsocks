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

/// The type of a command request. SOCKS4a has only `CONNECT` and `BIND`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SocksCommandType {
    /// Asks the server to connect to the destination.
    Connect = 0x01,
    /// Asks the server to wait for a connection from the destination.
    Bind = 0x02,
    /// Asks the server to forward UDP datagrams.
    UdpAssociate = 0x03,
    /// A type that is not defined by the protocol, with its code.
    Unknown(u8),
}

impl SocksCommandType {
    /// Returns the type that corresponds to the specified code, as defined in the protocol specification.
    pub fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::Connect,
            0x02 => Self::Bind,
            0x03 => Self::UdpAssociate,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code of this type, as defined in the protocol specification.
    pub fn code(self) -> u8 {
        match self {
            Self::Connect => 0x01,
            Self::Bind => 0x02,
            Self::UdpAssociate => 0x03,
            Self::Unknown(code) => code,
        }
    }
}

impl fmt::Display for SocksCommandType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Connect => "CONNECT",
            Self::Bind => "BIND",
            Self::UdpAssociate => "UDP_ASSOCIATE",
            Self::Unknown(_) => "UNKNOWN",
        };
        write!(f, "{name}({})", self.code())
    }
}
