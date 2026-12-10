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
use crate::requests::socket_connection::LookupClient;
use std::time::Duration;

pub(crate) struct SocketConfig {
    connect_timeout: Duration,
    requester: LookupClient,
}

impl SocketConfig {
    pub(crate) fn new(connect_timeout: Duration, requester: LookupClient) -> Self {
        Self {
            connect_timeout,
            requester,
        }
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn requester(&self) -> LookupClient {
        self.requester.clone()
    }
}
