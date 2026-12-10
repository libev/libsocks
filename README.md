# libsocks

A collection of SOCKS extensions for [libev](https://github.com/libev/libev) that make use with proxies easier.

## Overview

The core concepts of libsocks have been developed to make use with proxies easy, on both sides of the connection:

1. Interaction  
    Providing `Socks4SendHandler` and `Socks5SendHandler` to connect to a destination via a server, and
    `SocksReceiveHandler` to run a server.
2. Event System  
    Providing a `ReadyEvent` once the server has connected to the destination, and an `ErrorEvent` if the attempt
    fails, to know the result of the handshake without much hassle.
3. Serialization  
    Easy to use functions to encode and decode every SOCKS4, SOCKS4a and SOCKS5 message, to build your own handlers.

## Installation

Replace the `$VERSION` with the latest release version.

```toml
[dependencies]
libev-socks = "$VERSION"
libev = "0.9" # required for the SocketManager the handlers are added to
```

The minimum Rust version supported by libsocks is Rust 1.86.

## Examples

Some small example usages of the handlers supported by this library.

There is a complete [client](examples/http_request.rs) and [server](examples/address_filter.rs) written as examples.

### Socks5SendHandler

```rust
fn main() -> io::Result<()> {
    // The server resolves the host name
    let handler = Socks5SendHandler::host("example.com", 80)?
        .set_password("username", "password")?;

    // The handler goes first, so it sees the channel before your listener does
    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener(handler)
        .add_event_listener(HttpClient) // gets on_ready once the server has connected to the destination
        .build()?;
    manager.connect("127.0.0.1:1080")?.get()?;
    Ok(())
}
```

Use `Socks4SendHandler` for a SOCKS4 server, which takes a user ID instead of a password.

### SocksReceiveHandler

The handler provides a set of settings for the authentication, the destinations and the timeouts it wants to use:

* `set_password` and `set_authentication` - Choose the username and the password the clients have to send, or the
  function that checks them
* `set_token` and `set_secret` - Choose the token of a private authentication method, or the function
  that checks it
* `set_gssapi` - Choose the GSS-API security context of each connection and the protection level the clients need
* `set_address_filter` - Choose which addresses the server may connect to
* `set_connect_timeout` and `set_idle_timeout` - Choose how long a destination may take to connect, and how long a
  connection may stay idle

```rust
fn main() -> io::Result<()> {
    let server = SocksReceiveHandler::new()
        .set_password("username", "password")
        .set_connect_timeout(Duration::from_secs(10))
        .set_idle_timeout(Duration::from_secs(300));

    let manager = DefaultSocketManagerBuilder::new()
        .add_event_listener(server)
        .build()?;
    println!("Server listening on address: {}", manager.bind("127.0.0.1:1080")?);
    Ok(())
}
```
