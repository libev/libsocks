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

//! The GSS-API authentication method of SOCKS5, as defined in [RFC 1961](https://www.rfc-editor.org/rfc/rfc1961).

use std::fmt;
use std::io;

/// A GSS-API security context of one connection, such as a Kerberos one.
///
/// The handlers send its tokens until it is established, agree on the protection level with it, and then protect
/// every message of the connection with it. Implement it with the GSS-API library of your platform.
pub trait SecurityContext: Send {
    /// Processes the token of the remote side and returns the token to send to it, or an empty one if there is
    /// nothing to send.
    ///
    /// The token is `None` for the first call of a client. This is `gss_init_sec_context` on a client and
    /// `gss_accept_sec_context` on a server.
    ///
    /// # Errors
    ///
    /// Returns an error if the context cannot be established.
    fn process(&mut self, token: Option<&[u8]>) -> io::Result<Vec<u8>>;

    /// Tells whether the context is established.
    fn is_ready(&self) -> bool;

    /// Protects a message for the remote side, with confidentiality if `confidential` is `true`. This is `gss_wrap`.
    ///
    /// # Errors
    ///
    /// Returns an error if the message cannot be protected.
    fn encrypt(&mut self, confidential: bool, message: &[u8]) -> io::Result<Vec<u8>>;

    /// Returns the message of a token of the remote side. This is `gss_unwrap`.
    ///
    /// # Errors
    ///
    /// Returns an error if the token is not valid.
    fn decrypt(&mut self, token: &[u8]) -> io::Result<Vec<u8>>;
}

/// The protection level of the messages after the context is established.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivacyLevel {
    /// Every message is protected with integrity.
    Integrity = 0x01,
    /// Every message is protected with integrity and confidentiality.
    Confidentiality = 0x02,
    /// Each message is protected with integrity or confidentiality, as the local configuration chooses. The handlers
    /// choose confidentiality.
    Selective = 0x03,
    /// A level that is not defined.
    Unknown(u8),
}

impl PrivacyLevel {
    /// Returns the protection level of the specified code.
    pub fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::Integrity,
            0x02 => Self::Confidentiality,
            0x03 => Self::Selective,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code of this protection level.
    pub fn code(self) -> u8 {
        match self {
            Self::Integrity => 0x01,
            Self::Confidentiality => 0x02,
            Self::Selective => 0x03,
            Self::Unknown(code) => code,
        }
    }

    /// Tells whether the messages are protected with confidentiality.
    pub fn is_encrypted(self) -> bool {
        matches!(self, Self::Confidentiality | Self::Selective)
    }
}

impl fmt::Display for PrivacyLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Integrity => "INTEGRITY",
            Self::Confidentiality => "CONFIDENTIALITY",
            Self::Selective => "SELECTIVE",
            Self::Unknown(_) => "UNKNOWN",
        };
        write!(f, "{name}({})", self.code())
    }
}

/// The type of a GSS-API message.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// A token of the context setup.
    Authentication = 0x01,
    /// The protection level, protected by the context.
    Protection = 0x02,
    /// A message of the connection, protected by the context.
    Encapsulation = 0x03,
    /// The server refuses the client. It has no token.
    Abort = 0xFF,
    /// A type that is not defined.
    Unknown(u8) = 0x00,
}

impl MessageType {
    /// Returns the message type of the specified code.
    pub fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::Authentication,
            0x02 => Self::Protection,
            0x03 => Self::Encapsulation,
            0xFF => Self::Abort,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code of this message type.
    pub fn code(self) -> u8 {
        match self {
            Self::Authentication => 0x01,
            Self::Protection => 0x02,
            Self::Encapsulation => 0x03,
            Self::Abort => 0xFF,
            Self::Unknown(code) => code,
        }
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Authentication => "AUTHENTICATION",
            Self::Protection => "PROTECTION",
            Self::Encapsulation => "ENCAPSULATION",
            Self::Abort => "ABORT",
            Self::Unknown(_) => "UNKNOWN",
        };
        write!(f, "{name}({})", self.code())
    }
}
