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

use crate::entities::SocksVersion;

/// Represents the message that is expected next on a connection. Used by [`decode`](crate::handle::decode) to know which
/// message to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionStatus {
    /// The first request to a server, a SOCKS4a command request or a SOCKS5 initial request. The version is
    /// detected from the first byte.
    InitialRequest,
    /// A SOCKS4a `CONNECT` or `BIND` request.
    Socks4CommandRequest,
    /// A SOCKS4a response.
    Socks4CommandResponse,
    /// An initial SOCKS5 authentication method selection request.
    Socks5InitialRequest,
    /// An initial SOCKS5 authentication method selection response.
    Socks5InitialResponse,
    /// A SOCKS5 subnegotiation request for username-password authentication.
    Socks5PasswordAuthRequest,
    /// A SOCKS5 subnegotiation response for username-password authentication.
    Socks5PasswordAuthResponse,
    /// A SOCKS5 subnegotiation request for private authentication.
    Socks5PrivateAuthRequest,
    /// A SOCKS5 subnegotiation response for private authentication.
    Socks5PrivateAuthResponse,
    /// A SOCKS5 subnegotiation message for GSS-API authentication, of either side.
    Socks5GssapiMessage,
    /// A SOCKS5 request detail message.
    Socks5CommandRequest,
    /// A response to a SOCKS5 request detail message.
    Socks5CommandResponse,
}

impl ConnectionStatus {
    /// Returns the protocol version of the expected message, [`SocksVersion::Unknown`] with the code `0xFF` for
    /// [`InitialRequest`](Self::InitialRequest).
    pub fn version(self) -> SocksVersion {
        match self {
            Self::Socks4CommandRequest | Self::Socks4CommandResponse => SocksVersion::Socks4a,
            Self::InitialRequest => SocksVersion::Unknown(0xFF),
            _ => SocksVersion::Socks5,
        }
    }
}
