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

use crate::interactions::gssapi;

/// A SOCKS5 subnegotiation message for GSS-API authentication, as defined in
/// [RFC 1961](https://www.rfc-editor.org/rfc/rfc1961). Both sides send the same messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5GssapiMessage {
    pub(crate) message_type: gssapi::MessageType,
    pub(crate) token: Vec<u8>,
}

impl Socks5GssapiMessage {
    /// Returns the type of this message.
    pub fn message_type(&self) -> gssapi::MessageType {
        self.message_type
    }

    /// Returns the token of this message, empty for [`Abort`](gssapi::MessageType::Abort).
    pub fn token(&self) -> &[u8] {
        &self.token
    }
}
