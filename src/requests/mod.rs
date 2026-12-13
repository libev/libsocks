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

mod connection_status;
mod messages;
pub(crate) mod socket_client;
pub(crate) mod socket_connection;
mod socks4_response_status;
mod socks5_response_status;
mod socks_command_type;
mod socks_message;
pub(crate) mod wrapper;

pub use connection_status::ConnectionStatus;
pub use messages::*;
pub use socks_command_type::SocksCommandType;
pub use socks_message::SocksMessage;
pub use socks4_response_status::Socks4ResponseStatus;
pub use socks5_response_status::Socks5ResponseStatus;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display() {
        assert_eq!(
            Socks5ResponseStatus::from_code(0x42).to_string(),
            "UNKNOWN(66)"
        );
        assert_eq!(
            Socks5ResponseStatus::from_code(0x05),
            Socks5ResponseStatus::ConnectionRefused
        );
        assert_eq!(Socks5ResponseStatus::ConnectionRefused.code(), 0x05);
    }
}
