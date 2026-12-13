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
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SocksVersion {
    /// SOCKS protocol version 4a (or 4).
    Socks4a = 4,
    /// SOCKS protocol version 5.
    Socks5 = 5,
    /// Unknown protocol version, with its code.
    Unknown(u8) = 0x00,
}

impl SocksVersion {
    /// Returns the [`SocksVersion`] that corresponds to the specified version field value, as defined in the protocol
    /// specification, or [`Unknown`](Self::Unknown) if the value does not represent a known SOCKS protocol version.
    pub fn from_code(code: u8) -> Self {
        match code {
            4 => Self::Socks4a,
            5 => Self::Socks5,
            _ => Self::Unknown(code),
        }
    }

    /// Returns the value of the version field, as defined in the protocol specification.
    pub fn code(self) -> u8 {
        match self {
            Self::Socks4a => 4,
            Self::Socks5 => 5,
            Self::Unknown(code) => code,
        }
    }
}

impl fmt::Display for SocksVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socks4a => f.write_str("SOCKS4a"),
            Self::Socks5 => f.write_str("SOCKS5"),
            Self::Unknown(code) => write!(f, "UNKNOWN({code})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::EntityBuilder;
    use crate::requests::{ConnectionStatus, Socks4ResponseStatus};
    use std::net::Ipv4Addr;

    #[test]
    fn version() {
        assert_eq!(SocksVersion::from_code(4), SocksVersion::Socks4a);
        assert_eq!(SocksVersion::from_code(5), SocksVersion::Socks5);
        assert_eq!(SocksVersion::from_code(0), SocksVersion::Unknown(0));
        assert_eq!(SocksVersion::Unknown(0x42).code(), 0x42);
        assert_eq!(SocksVersion::Unknown(0x42).to_string(), "UNKNOWN(66)");
        assert_eq!(SocksVersion::Socks4a.to_string(), "SOCKS4a");
        let request = EntityBuilder::socks5_initial_request(vec![]);
        assert_eq!(request.version(), SocksVersion::Socks5);
        let response = EntityBuilder::socks4_command_response(
            Socks4ResponseStatus::Success,
            Ipv4Addr::UNSPECIFIED,
            0,
        );
        assert_eq!(response.version(), SocksVersion::Socks4a);
        assert_eq!(
            ConnectionStatus::Socks4CommandResponse.version(),
            SocksVersion::Socks4a
        );
        assert_eq!(
            ConnectionStatus::InitialRequest.version(),
            SocksVersion::Unknown(0xFF)
        );
    }
}
