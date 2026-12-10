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

mod socks4_send_handler;
mod socks5_send_handler;
mod socks_message_handler;
mod socks_receive_handler;

pub use crate::utils::codec::socks_message_decoder::handle as decode;
pub use crate::utils::codec::socks_message_encoder::handle as encode;
pub(crate) use socks_message_handler::SocksMessageHandler;
pub use socks_receive_handler::SocksReceiveHandler;
pub use socks4_send_handler::Socks4SendHandler;
pub use socks5_send_handler::Socks5SendHandler;
