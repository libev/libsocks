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

/// The status of a SOCKS4a response.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Socks4ResponseStatus {
    /// The request was granted.
    Success = 0x5a,
    /// The request was rejected or failed.
    RejectedOrFailed = 0x5b,
    /// The request was rejected because the server could not connect to the identd of the client.
    IdentdUnreachable = 0x5c,
    /// The request was rejected because the identd of the client reported a different user ID.
    IdentdAuthFailure = 0x5d,
    /// A status that is not defined by the protocol, with its code.
    Unknown(u8),
}

impl Socks4ResponseStatus {
    /// Returns the status that corresponds to the specified code, as defined in the protocol specification.
    pub fn from_code(code: u8) -> Self {
        match code {
            0x5a => Self::Success,
            0x5b => Self::RejectedOrFailed,
            0x5c => Self::IdentdUnreachable,
            0x5d => Self::IdentdAuthFailure,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code of this status, as defined in the protocol specification.
    pub fn code(self) -> u8 {
        match self {
            Self::Success => 0x5a,
            Self::RejectedOrFailed => 0x5b,
            Self::IdentdUnreachable => 0x5c,
            Self::IdentdAuthFailure => 0x5d,
            Self::Unknown(code) => code,
        }
    }

    /// Returns `true` if and only if this status is [`Success`](Self::Success).
    pub fn is_ok(self) -> bool {
        self == Self::Success
    }
}

impl fmt::Display for Socks4ResponseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Success => "SUCCESS",
            Self::RejectedOrFailed => "REJECTED_OR_FAILED",
            Self::IdentdUnreachable => "IDENTD_UNREACHABLE",
            Self::IdentdAuthFailure => "IDENTD_AUTH_FAILURE",
            Self::Unknown(_) => "UNKNOWN",
        };
        write!(f, "{name}({})", self.code())
    }
}
