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
use crate::requests::socket_connection::{AddressFilter, LookupClient};
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct SocketConfig {
    address_filter: Option<Arc<AddressFilter>>,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    requester: LookupClient,
}

impl SocketConfig {
    pub(crate) fn new(
        address_filter: Option<Arc<AddressFilter>>,
        connect_timeout: Duration,
        idle_timeout: Option<Duration>,
        requester: LookupClient,
    ) -> Self {
        Self {
            address_filter,
            connect_timeout,
            idle_timeout,
            requester,
        }
    }

    pub fn address_filter(&self) -> Option<Arc<AddressFilter>> {
        self.address_filter.clone()
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout
    }

    pub fn requester(&self) -> LookupClient {
        self.requester.clone()
    }
}
