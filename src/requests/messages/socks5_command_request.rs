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
use crate::requests::SocksCommandType;

/// A SOCKS5 request detail message, as defined in
/// [section 4 of RFC 1928](https://www.rfc-editor.org/rfc/rfc1928#section-4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5CommandRequest {
    pub(crate) command_type: SocksCommandType,
    pub(crate) address: SocksAddress,
    pub(crate) port: u16,
}

impl Socks5CommandRequest {
    /// Returns the type of this request.
    pub fn command_type(&self) -> SocksCommandType {
        self.command_type
    }

    /// Returns the `DST.ADDR` field of this request.
    pub fn address(&self) -> &SocksAddress {
        &self.address
    }

    /// Returns the `DST.PORT` field of this request.
    pub fn port(&self) -> u16 {
        self.port
    }
}
