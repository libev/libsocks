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

use crate::entities::Destination;
use crate::requests::SocksMessage;
use crate::requests::wrapper::Wrapper;
use std::fmt::Debug;

/// Leads the handshake of one protocol, one request after the other.
pub(crate) trait ConnectNode: Debug + Clone + Send + Sync + 'static {
    fn version(&self) -> &'static str;

    fn authentication(&self) -> &'static str;

    /// Runs the handshake from the beginning, as every channel gets its own copy of the handler. Returns the first request.
    fn run(&mut self, destination: &Destination) -> SocksMessage;

    /// Returns the next request, or `None` when there is nothing more to send. Then `is_done` tells whether the server
    /// has connected to the destination.
    fn handle_response(
        &mut self,
        destination: &Destination,
        response: SocksMessage,
    ) -> Result<Option<SocksMessage>, String>;

    /// Returns the request that follows the one that was sent, with no response between them.
    fn next_packet(&mut self) -> Option<SocksMessage> {
        None
    }

    /// Returns the wrapper of the messages, once the protection level is agreed.
    fn wrapper(&self) -> Option<Wrapper> {
        None
    }

    fn is_done(&self) -> bool;
}
