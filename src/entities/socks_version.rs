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

/// The version of SOCKS protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SocksVersion {
    /// SOCKS protocol version 4a (or 4).
    Socks4a,
    /// SOCKS protocol version 5.
    Socks5,
    /// Unknown protocol version.
    Unknown,
}

impl SocksVersion {
    /// Returns the [`SocksVersion`] that corresponds to the specified version field value, as defined in the protocol
    /// specification, or [`Unknown`](Self::Unknown) if the value does not represent a known SOCKS protocol version.
    pub fn from_code(code: u8) -> Self {
        match code {
            4 => Self::Socks4a,
            5 => Self::Socks5,
            _ => Self::Unknown,
        }
    }

    /// Returns the value of the version field, as defined in the protocol specification. `0xFF` for
    /// [`Unknown`](Self::Unknown).
    pub fn code(self) -> u8 {
        match self {
            Self::Socks4a => 4,
            Self::Socks5 => 5,
            Self::Unknown => 0xFF,
        }
    }
}

impl fmt::Display for SocksVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Socks4a => "SOCKS4a",
            Self::Socks5 => "SOCKS5",
            Self::Unknown => "UNKNOWN",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requests::{ConnectionStatus, Socks4ResponseStatus, SocksMessage};
    use std::net::Ipv4Addr;

    #[test]
    fn version() {
        assert_eq!(SocksVersion::from_code(4), SocksVersion::Socks4a);
        assert_eq!(SocksVersion::from_code(5), SocksVersion::Socks5);
        assert_eq!(SocksVersion::from_code(0), SocksVersion::Unknown);
        assert_eq!(SocksVersion::Unknown.code(), 0xFF);
        assert_eq!(SocksVersion::Socks4a.to_string(), "SOCKS4a");
        let request = SocksMessage::Socks5InitialRequest { methods: vec![] };
        assert_eq!(request.version(), SocksVersion::Socks5);
        let response = SocksMessage::Socks4CommandResponse {
            status: Socks4ResponseStatus::Success,
            address: Ipv4Addr::UNSPECIFIED,
            port: 0,
        };
        assert_eq!(response.version(), SocksVersion::Socks4a);
        assert_eq!(
            ConnectionStatus::Socks4CommandResponse.version(),
            SocksVersion::Socks4a
        );
        assert_eq!(
            ConnectionStatus::InitialRequest.version(),
            SocksVersion::Unknown
        );
    }
}
