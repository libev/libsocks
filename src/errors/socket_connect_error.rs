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

/// The handshake with the server failed, or the server could not connect to the destination.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SocketConnectError {
    message: String,
}

impl SocketConnectError {
    pub(crate) fn new(message: String) -> Self {
        Self { message }
    }

    /// Returns the message, with the protocol, the authentication scheme, the server address and the destination
    /// address.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for SocketConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SocketConnectError {}

impl From<SocketConnectError> for std::io::Error {
    fn from(error: SocketConnectError) -> Self {
        Self::new(std::io::ErrorKind::ConnectionRefused, error)
    }
}
