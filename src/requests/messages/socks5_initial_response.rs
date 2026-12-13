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

use crate::interactions::Authentication;

/// An initial SOCKS5 authentication method selection response, as defined in
/// [section 3 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5InitialResponse {
    pub(crate) method: Authentication,
}

impl Socks5InitialResponse {
    /// Returns the `METHOD` field of this response.
    pub fn method(&self) -> Authentication {
        self.method
    }
}
