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
use crate::interactions::{Authentication, Secret, authentication, gssapi};
use crate::requests::*;
use std::net::Ipv4Addr;

/// Builds the messages of the protocol.
pub struct EntityBuilder;

impl EntityBuilder {
    /// Creates a SOCKS4a `CONNECT` or `BIND` request. The address is the `DSTIP` field, or the host name of a SOCKS4a
    /// request.
    pub fn socks4_command_request(
        command_type: SocksCommandType,
        address: SocksAddress,
        port: u16,
        user_id: String,
    ) -> SocksMessage {
        SocksMessage::Socks4CommandRequest(Socks4CommandRequest {
            command_type,
            address,
            port,
            user_id,
        })
    }

    /// Creates a SOCKS4a response.
    pub fn socks4_command_response(
        status: Socks4ResponseStatus,
        address: Ipv4Addr,
        port: u16,
    ) -> SocksMessage {
        SocksMessage::Socks4CommandResponse(Socks4CommandResponse {
            status,
            address,
            port,
        })
    }

    /// Creates an initial SOCKS5 authentication method selection request, as defined in
    /// [section 3 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-3).
    pub fn socks5_initial_request(methods: Vec<Authentication>) -> SocksMessage {
        SocksMessage::Socks5InitialRequest(Socks5InitialRequest { methods })
    }

    /// Creates an initial SOCKS5 authentication method selection response, as defined in
    /// [section 3 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-3).
    pub fn socks5_initial_response(method: Authentication) -> SocksMessage {
        SocksMessage::Socks5InitialResponse(Socks5InitialResponse { method })
    }

    /// Creates a SOCKS5 subnegotiation request for username-password authentication, as defined in
    /// [section 2 of RFC 1929](https://www.rfc-editor.org/rfc/rfc1929#section-2).
    pub fn socks5_password_auth_request(username: Vec<u8>, password: Vec<u8>) -> SocksMessage {
        SocksMessage::Socks5PasswordAuthRequest(Socks5PasswordAuthRequest {
            username,
            password: Secret::new(password),
        })
    }

    /// Creates a SOCKS5 subnegotiation response for username-password authentication, as defined in
    /// [section 2 of RFC 1929](https://www.rfc-editor.org/rfc/rfc1929#section-2).
    pub fn socks5_password_auth_response(status: authentication::Status) -> SocksMessage {
        SocksMessage::Socks5PasswordAuthResponse(Socks5PasswordAuthResponse { status })
    }

    /// Creates a SOCKS5 subnegotiation request for private authentication.
    pub fn socks5_private_auth_request(token: Vec<u8>) -> SocksMessage {
        SocksMessage::Socks5PrivateAuthRequest(Socks5PrivateAuthRequest {
            token: Secret::new(token),
        })
    }

    /// Creates a SOCKS5 subnegotiation response for private authentication.
    pub fn socks5_private_auth_response(status: authentication::Status) -> SocksMessage {
        SocksMessage::Socks5PrivateAuthResponse(Socks5PrivateAuthResponse { status })
    }

    /// Creates a SOCKS5 subnegotiation message for GSS-API authentication, as defined in
    /// [RFC 1961](https://www.rfc-editor.org/rfc/rfc1961). The token is empty for
    /// [`Abort`](gssapi::MessageType::Abort).
    pub fn socks5_gssapi_message(
        message_type: gssapi::MessageType,
        token: Vec<u8>,
    ) -> SocksMessage {
        SocksMessage::Socks5GssapiMessage(Socks5GssapiMessage {
            message_type,
            token,
        })
    }

    /// Creates a SOCKS5 request detail message, as defined in
    /// [section 4 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-4).
    pub fn socks5_command_request(
        command_type: SocksCommandType,
        address: SocksAddress,
        port: u16,
    ) -> SocksMessage {
        SocksMessage::Socks5CommandRequest(Socks5CommandRequest {
            command_type,
            address,
            port,
        })
    }

    /// Creates a response to a SOCKS5 request detail message, as defined in
    /// [section 6 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-6).
    pub fn socks5_command_response(
        status: Socks5ResponseStatus,
        address: SocksAddress,
        port: u16,
    ) -> SocksMessage {
        SocksMessage::Socks5CommandResponse(Socks5CommandResponse {
            status,
            address,
            port,
        })
    }
}
