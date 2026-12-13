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

use libev::{DefaultSocketManagerBuilder, ManagerBase};
use libev_socks::handle::SocksReceiveHandler;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use std::{env, io};

// Allows only the public addresses. The clients cannot reach the machines next to the server
fn is_public(address: &SocketAddr) -> bool {
    match address.ip() {
        IpAddr::V4(ip) => {
            !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified())
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_unspecified())
        }
    }
}

// Runs a SOCKS server that connects only to public addresses:
//   cargo run --example address_filter -- [address] [username:password]
//
// Try it with the other example, or with curl, which resolves the host with the server:
//   cargo run --example http_request
//   curl --proxy socks5h://127.0.0.1:1080 http://example.com
fn main() -> io::Result<()> {
    // The address to listen on and the credentials can be provided from the command line
    let address = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("127.0.0.1:1080"));

    // Host names are checked after they are resolved, so a host cannot hide a private address
    // Gives up on a destination after 10 seconds, and closes a connection that is idle for 5 minutes
    let mut server = SocksReceiveHandler::new()
        .set_address_filter(is_public)
        .set_connect_timeout(Duration::from_secs(10))
        .set_idle_timeout(Duration::from_secs(300));
    // Without credentials every client is allowed, with them only SOCKS5 clients that send them
    if let Some(credentials) = env::args().nth(2) {
        let (username, password) = credentials
            .split_once(':')
            .unwrap_or((credentials.as_str(), ""));
        server = server.set_password(username, password);
    }

    // To start the socket manager, you have to use the DefaultSocketManagerBuilder
    let manager = DefaultSocketManagerBuilder::new()
        // Every client gets its own clone of the handler
        .add_event_listener(server)
        // Once you're done configuring your socket manager, call build to start it
        .build()?;

    // bind(...) starts accepting the clients on the address
    println!("Server listening on address: {}", manager.bind(address)?);

    // The connections are handled on the thread pools. The main thread waits here until Enter is pressed
    io::stdin().read_line(&mut String::new())?;
    manager.shutdown();
    Ok(())
}
