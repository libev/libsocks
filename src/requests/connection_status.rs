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

/// Represents the message that is expected next on a connection. Used by [`decode`](crate::handle::decode) to know which
/// message to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionStatus {
    /// An initial SOCKS5 authentication method selection request.
    Socks5InitialRequest,
    /// An initial SOCKS5 authentication method selection response.
    Socks5InitialResponse,
    /// A SOCKS5 subnegotiation request for username-password authentication.
    Socks5PasswordAuthRequest,
    /// A SOCKS5 subnegotiation response for username-password authentication.
    Socks5PasswordAuthResponse,
    /// A SOCKS5 request detail message.
    Socks5CommandRequest,
    /// A response to a SOCKS5 request detail message.
    Socks5CommandResponse,
}
