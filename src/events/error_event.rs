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

use crate::errors::SocketConnectError;
use libev::events::GenericEvent;

/// Indicates a failed connection attempt to the destination via the server. The channel is closed, and
/// [`on_ready`](libev::hooks::ListenerAdapter::on_ready) never comes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorEvent {
    error: SocketConnectError,
}

impl ErrorEvent {
    pub(crate) fn new(error: SocketConnectError) -> Self {
        Self { error }
    }

    /// Returns the error that describes the failure.
    pub fn error(&self) -> &SocketConnectError {
        &self.error
    }
}

impl GenericEvent for ErrorEvent {}
