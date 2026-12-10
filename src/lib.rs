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

//! This open source library implements the SOCKS4, SOCKS4a and SOCKS5 protocols for [`libev`]. It provides the
//! encoder, the decoder and their related message types, and handlers for both sides of a connection via a server.
//!
//! Use [`Socks4SendHandler`] or [`Socks5SendHandler`] to connect to a destination via a server, and
//! [`SocksReceiveHandler`] to run a server. Each handler is an event listener of a libev
//! [`SocketManager`](libev::SocketManager).
//!
//! [`Socks4SendHandler`]: handle::Socks4SendHandler
//! [`Socks5SendHandler`]: handle::Socks5SendHandler
//! [`SocksReceiveHandler`]: handle::SocksReceiveHandler

/// Entities representing the objects of the protocol, like addresses and versions.
pub mod entities;
/// The errors of the decoder and the handlers.
pub mod errors;
/// The events that the send handlers fire to the next listeners of the channel.
pub mod events;
/// The handlers that connect to a destination via a server or run a server, and the encoder and the decoder of the
/// SOCKS messages.
pub mod handle;
/// The authentication of a client, with its methods, statuses and secrets.
pub mod interactions;
/// The requests and responses of the protocol, with their command types and statuses.
pub mod requests;
mod utils;
