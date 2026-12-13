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

/// A SOCKS5 subnegotiation request for username-password authentication, as defined in
/// [section 2 of RFC 1929](https://www.rfc-editor.org/rfc/rfc1929#section-2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5PasswordAuthRequest {
    pub(crate) username: Vec<u8>,
    pub(crate) password: Secret<Vec<u8>>,
}

impl Socks5PasswordAuthRequest {
    /// Returns the username of this request.
    pub fn username(&self) -> &[u8] {
        &self.username
    }

    /// Returns the password of this request.
    pub fn password(&self) -> &Secret<Vec<u8>> {
        &self.password
    }
}
