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
use crate::interactions::{Authentication, authentication};
use crate::requests::{Socks5ResponseStatus, SocksCommandType};

/// A SOCKS5 protocol message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocksMessage {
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
        username: String,
        /// The password of this request.
        password: String,
    },
    /// A SOCKS5 subnegotiation response for username-password authentication, as defined in
    /// [section 2 of RFC 1929](https://www.rfc-editor.org/rfc/rfc1929#section-2).
    Socks5PasswordAuthResponse {
        /// The status of this response.
        status: authentication::Status,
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
