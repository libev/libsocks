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

//! The authentication methods of SOCKS5, and the status of their subnegotiation.

use std::fmt;

/// The authentication method of SOCKS5.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Authentication {
    /// No authentication is required.
    Missing = 0x00,
    /// GSS-API authentication, as defined in [RFC 1961](https://www.rfc-editor.org/rfc/rfc1961).
    Gssapi = 0x01,
    /// Username-password authentication, as defined in [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929).
    Password = 0x02,
    /// Indicates that the server does not accept any authentication methods the client proposed.
    Unaccepted = 0xFF,
    /// A private authentication method, with its code in `0x80` to `0xFE`.
    Private(u8) = 0x80,
    /// A method that is not defined by the protocol, with its code.
    Unknown(u8) = 0x03,
}

impl Authentication {
    /// Returns the method that corresponds to the specified code, as defined in the protocol specification.
    pub fn from_code(code: u8) -> Self {
        match code {
            0x00 => Self::Missing,
            0x01 => Self::Gssapi,
            0x02 => Self::Password,
            0xFF => Self::Unaccepted,
            0x80..=0xFE => Self::Private(code),
            other => Self::Unknown(other),
        }
    }

    /// Returns the code of this method, as defined in the protocol specification.
    pub fn code(self) -> u8 {
        match self {
            Self::Missing => 0x00,
            Self::Gssapi => 0x01,
            Self::Password => 0x02,
            Self::Unaccepted => 0xFF,
            Self::Private(code) | Self::Unknown(code) => code,
        }
    }

    /// Returns `true` if and only if the code of this method is in the private range, `0x80` to `0xFE`.
    pub fn is_private(self) -> bool {
        (0x80..=0xFE).contains(&self.code())
    }
}

impl fmt::Display for Authentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code();
        match self {
            Self::Missing => write!(f, "NO_AUTH({code})"),
            Self::Gssapi => write!(f, "GSSAPI({code})"),
            Self::Password => write!(f, "PASSWORD({code})"),
            Self::Unaccepted => write!(f, "UNACCEPTED({code})"),
            Self::Private(_) => write!(f, "PRIVATE_{code}({code})"),
            Self::Unknown(_) => write!(f, "UNKNOWN({code})"),
        }
    }
}

/// The status of a SOCKS5 password or private authentication response.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// The authentication succeeded.
    Success = 0x00,
    /// The authentication failed.
    Failure = 0xFF,
    /// A status that is not defined by the protocol, with its code.
    Unknown(u8) = 0x01,
}

impl Status {
    /// Returns the status that corresponds to the specified code, as defined in the protocol specification.
    pub fn from_code(code: u8) -> Self {
        match code {
            0x00 => Self::Success,
            0xFF => Self::Failure,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code of this status, as defined in the protocol specification.
    pub fn code(self) -> u8 {
        match self {
            Self::Success => 0x00,
            Self::Failure => 0xFF,
            Self::Unknown(code) => code,
        }
    }

    /// Returns `true` if and only if this status is [`Success`](Self::Success).
    pub fn is_ok(self) -> bool {
        self == Self::Success
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Success => "SUCCESS",
            Self::Failure => "FAILURE",
            Self::Unknown(_) => "UNKNOWN",
        };
        write!(f, "{name}({})", self.code())
    }
}
