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
use crate::requests::{
    Socks4CommandRequest, Socks4CommandResponse, Socks5CommandRequest, Socks5CommandResponse,
    Socks5GssapiMessage, Socks5InitialRequest, Socks5InitialResponse, Socks5PasswordAuthRequest,
    Socks5PasswordAuthResponse, Socks5PrivateAuthRequest, Socks5PrivateAuthResponse,
};

/// A SOCKS protocol message, of either version.
///
/// Messages are built with [`EntityBuilder`](crate::entities::EntityBuilder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocksMessage {
    /// A SOCKS4a `CONNECT` or `BIND` request.
    Socks4CommandRequest(Socks4CommandRequest),
    /// A SOCKS4a response.
    Socks4CommandResponse(Socks4CommandResponse),
    /// An initial SOCKS5 authentication method selection request.
    Socks5InitialRequest(Socks5InitialRequest),
    /// An initial SOCKS5 authentication method selection response.
    Socks5InitialResponse(Socks5InitialResponse),
    /// A SOCKS5 subnegotiation request for username-password authentication.
    Socks5PasswordAuthRequest(Socks5PasswordAuthRequest),
    /// A SOCKS5 subnegotiation response for username-password authentication.
    Socks5PasswordAuthResponse(Socks5PasswordAuthResponse),
    /// A SOCKS5 subnegotiation request for private authentication.
    Socks5PrivateAuthRequest(Socks5PrivateAuthRequest),
    /// A SOCKS5 subnegotiation response for private authentication.
    Socks5PrivateAuthResponse(Socks5PrivateAuthResponse),
    /// A SOCKS5 subnegotiation message for GSS-API authentication.
    Socks5GssapiMessage(Socks5GssapiMessage),
    /// A SOCKS5 request detail message.
    Socks5CommandRequest(Socks5CommandRequest),
    /// A response to a SOCKS5 request detail message.
    Socks5CommandResponse(Socks5CommandResponse),
}

impl SocksMessage {
    /// Returns the protocol version of this message.
    pub fn version(&self) -> SocksVersion {
        match self {
            Self::Socks4CommandRequest(_) | Self::Socks4CommandResponse(_) => SocksVersion::Socks4a,
            _ => SocksVersion::Socks5,
        }
    }
}
