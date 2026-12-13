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

/// The status of a SOCKS5 response.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Socks5ResponseStatus {
    /// The request was granted.
    Success = 0x00,
    /// General failure of the server.
    Failure = 0x01,
    /// The connection is not allowed by the rules of the server.
    Forbidden = 0x02,
    /// The network is unreachable.
    NetworkUnreachable = 0x03,
    /// The host is unreachable.
    HostUnreachable = 0x04,
    /// The connection was refused by the destination.
    ConnectionRefused = 0x05,
    /// The TTL expired.
    TtlExpired = 0x06,
    /// The command type is not supported.
    CommandUnsupported = 0x07,
    /// The address type is not supported.
    AddressUnsupported = 0x08,
    /// A status that is not defined by the protocol, with its code.
    Unknown(u8),
}

impl Socks5ResponseStatus {
    /// Returns the status that corresponds to the specified code, as defined in the protocol specification.
    pub fn from_code(code: u8) -> Self {
        match code {
            0x00 => Self::Success,
            0x01 => Self::Failure,
            0x02 => Self::Forbidden,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x06 => Self::TtlExpired,
            0x07 => Self::CommandUnsupported,
            0x08 => Self::AddressUnsupported,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code of this status, as defined in the protocol specification.
    pub fn code(self) -> u8 {
        match self {
            Self::Success => 0x00,
            Self::Failure => 0x01,
            Self::Forbidden => 0x02,
            Self::NetworkUnreachable => 0x03,
            Self::HostUnreachable => 0x04,
            Self::ConnectionRefused => 0x05,
            Self::TtlExpired => 0x06,
            Self::CommandUnsupported => 0x07,
            Self::AddressUnsupported => 0x08,
            Self::Unknown(code) => code,
        }
    }

    /// Returns `true` if and only if this status is [`Success`](Self::Success).
    pub fn is_ok(self) -> bool {
        self == Self::Success
    }
}

impl fmt::Display for Socks5ResponseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Success => "SUCCESS",
            Self::Failure => "FAILURE",
            Self::Forbidden => "FORBIDDEN",
            Self::NetworkUnreachable => "NETWORK_UNREACHABLE",
            Self::HostUnreachable => "HOST_UNREACHABLE",
            Self::ConnectionRefused => "CONNECTION_REFUSED",
            Self::TtlExpired => "TTL_EXPIRED",
            Self::CommandUnsupported => "COMMAND_UNSUPPORTED",
            Self::AddressUnsupported => "ADDRESS_UNSUPPORTED",
            Self::Unknown(_) => "UNKNOWN",
        };
        write!(f, "{name}({})", self.code())
    }
}
