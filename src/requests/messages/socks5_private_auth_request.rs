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

use crate::interactions::Secret;

/// A SOCKS5 subnegotiation request for private authentication.
///
/// [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-3) reserves the method codes `0x80` to `0xFE` for
/// private authentication methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5PrivateAuthRequest {
    pub(crate) token: Secret<Vec<u8>>,
}

impl Socks5PrivateAuthRequest {
    /// Returns the private token of this request.
    pub fn token(&self) -> &Secret<Vec<u8>> {
        &self.token
    }
}
