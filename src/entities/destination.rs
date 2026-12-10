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

use crate::entities::SocksAddress;
use crate::utils::codec::MAX_FIELD_LENGTH;
use crate::utils::io_util::ascii_host;
use std::fmt;
use std::io;
use std::net::SocketAddr;

/// The address and the port of the destination to connect to via the server. Displayed as `host:port`, or
/// `[address]:port` for IPv6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    pub(crate) address: SocksAddress,
    pub(crate) port: u16,
}

impl Destination {
    /// Returns the address of the destination.
    pub fn address(&self) -> &SocksAddress {
        &self.address
    }

    /// Returns the port of the destination.
    pub fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn resolved(address: SocketAddr) -> Self {
        Self {
            address: address.ip().into(),
            port: address.port(),
        }
    }

    /// The length is checked as it is sent, after the host name is converted to ASCII.
    pub(crate) fn host(host: String, port: u16) -> io::Result<Self> {
        let ascii = ascii_host(&host)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        if ascii.len() > MAX_FIELD_LENGTH {
            let message =
                format!("host may not be longer than {MAX_FIELD_LENGTH} bytes. Provided: {host}");
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        Ok(Self {
            address: SocksAddress::Host(host),
            port,
        })
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.address {
            SocksAddress::Ipv6(address) => write!(f, "[{address}]:{}", self.port),
            address => write!(f, "{address}:{}", self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host() {
        assert!(Destination::host("a".repeat(255), 80).is_ok());
        assert!(Destination::host("a".repeat(256), 80).is_err());
        // 188 bytes of UTF-8, but 503 once every `ü` becomes `xn--tda`
        assert!(Destination::host(vec!["ü"; 63].join("."), 80).is_err());
    }

    #[test]
    fn display() {
        let destination =
            |address: &str| Destination::resolved(address.parse().unwrap()).to_string();
        assert_eq!(destination("10.0.0.1:80"), "10.0.0.1:80");
        assert_eq!(destination("[::1]:80"), "[::1]:80");
        assert_eq!(
            Destination::host(String::from("example.com"), 443)
                .unwrap()
                .to_string(),
            "example.com:443"
        );
    }
}
