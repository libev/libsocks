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

/// A SOCKS4a `CONNECT` or `BIND` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks4CommandRequest {
    pub(crate) command_type: SocksCommandType,
    pub(crate) address: SocksAddress,
    pub(crate) port: u16,
    pub(crate) user_id: String,
}

impl Socks4CommandRequest {
    /// Returns the type of this request.
    pub fn command_type(&self) -> SocksCommandType {
        self.command_type
    }

    /// Returns the `DSTIP` field of this request, or the host name of a SOCKS4a request.
    pub fn address(&self) -> &SocksAddress {
        &self.address
    }

    /// Returns the `DSTPORT` field of this request.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the `USERID` field of this request.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
}
