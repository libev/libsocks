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

use crate::entities::{SocksAddress, SocksVersion};
use crate::interactions::{Authentication, Secret, authentication, gssapi};
use crate::requests::{Socks4ResponseStatus, Socks5ResponseStatus, SocksCommandType};
use std::net::Ipv4Addr;

/// A SOCKS protocol message, of either version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocksMessage {
    /// A SOCKS4a `CONNECT` or `BIND` request.
    Socks4CommandRequest {
        /// The type of this request.
        command_type: SocksCommandType,
        /// The `DSTIP` field of this request, or the host name of a SOCKS4a request.
        address: SocksAddress,
        /// The `DSTPORT` field of this request.
        port: u16,
        /// The `USERID` field of this request.
        user_id: String,
    },
    /// A SOCKS4a response.
    Socks4CommandResponse {
        /// The status of this response.
        status: Socks4ResponseStatus,
        /// The `DSTIP` field of this response.
        address: Ipv4Addr,
        /// The `DSTPORT` field of this response.
        port: u16,
    },
    /// An initial SOCKS5 authentication method selection request, as defined in
    /// [section 3 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-3).
    Socks5InitialRequest {
        /// The list of desired authentication methods.
        methods: Vec<Authentication>,
    },
    /// An initial SOCKS5 authentication method selection response, as defined in
    /// [section 3 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-3).
    Socks5InitialResponse {
        /// The `METHOD` field of this response.
        method: Authentication,
    },
    /// A SOCKS5 subnegotiation request for username-password authentication, as defined in
    /// [section 2 of RFC 1929](https://www.rfc-editor.org/rfc/rfc1929#section-2).
    Socks5PasswordAuthRequest {
        /// The username of this request.
        username: Vec<u8>,
        /// The password of this request.
        password: Secret<Vec<u8>>,
    },
    /// A SOCKS5 subnegotiation response for username-password authentication, as defined in
    /// [section 2 of RFC 1929](https://www.rfc-editor.org/rfc/rfc1929#section-2).
    Socks5PasswordAuthResponse {
        /// The status of this response.
        status: authentication::Status,
    },
    /// A SOCKS5 subnegotiation request for private authentication.
    ///
    /// [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-3) reserves the method codes `0x80` to `0xFE` for
    /// private authentication methods.
    Socks5PrivateAuthRequest {
        /// The private token of this request.
        token: Secret<Vec<u8>>,
    },
    /// A SOCKS5 subnegotiation response for private authentication.
    Socks5PrivateAuthResponse {
        /// The status of this response.
        status: authentication::Status,
    },
    /// A SOCKS5 subnegotiation message for GSS-API authentication, as defined in
    /// [RFC 1961](https://www.rfc-editor.org/rfc/rfc1961). Both sides send the same messages.
    Socks5GssapiMessage {
        /// The type of this message.
        message_type: gssapi::MessageType,
        /// The token of this message, empty for [`Abort`](gssapi::MessageType::Abort).
        token: Vec<u8>,
    },
    /// A SOCKS5 request detail message, as defined in
    /// [section 4 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-4).
    Socks5CommandRequest {
        /// The type of this request.
        command_type: SocksCommandType,
        /// The `DST.ADDR` field of this request.
        address: SocksAddress,
        /// The `DST.PORT` field of this request.
        port: u16,
    },
    /// A response to a SOCKS5 request detail message, as defined in
    /// [section 6 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-6).
    Socks5CommandResponse {
        /// The status of this response.
        status: Socks5ResponseStatus,
        /// The `BND.ADDR` field of this response.
        address: SocksAddress,
        /// The `BND.PORT` field of this response.
        port: u16,
    },
}

impl SocksMessage {
    /// Returns the protocol version of this message.
    pub fn version(&self) -> SocksVersion {
        match self {
            Self::Socks4CommandRequest { .. } | Self::Socks4CommandResponse { .. } => {
                SocksVersion::Socks4a
            }
            _ => SocksVersion::Socks5,
        }
    }
}
