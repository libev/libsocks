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

use crate::entities::*;
use crate::interactions::*;
use crate::requests::*;
use crate::utils::helpers::invalid;
use crate::utils::io_util::{ascii_host, put_address, put_c_string, put_prefixed};
use bytes::{BufMut, BytesMut};
use std::io;
use std::net::Ipv4Addr;

/// Encodes the specified message into bytes, as defined in the protocol specification.
///
/// # Errors
///
/// Returns an error if a field of the message is longer than 255 bytes, or holds a value that the protocol cannot
/// send.
pub fn handle(message: &SocksMessage) -> io::Result<BytesMut> {
    handle_internally(message, BytesMut::new())
}

fn handle_internally(message: &SocksMessage, mut out: BytesMut) -> io::Result<BytesMut> {
    match message {
        SocksMessage::Socks4CommandRequest {
            command_type,
            address,
            port,
            user_id,
        } => socks4_command_request(&mut out, *command_type, address, *port, user_id),
        SocksMessage::Socks4CommandResponse {
            status,
            address,
            port,
        } => socks4_command_response(&mut out, *status, *address, *port),
        SocksMessage::Socks5InitialRequest { methods } => socks5_initial_request(&mut out, methods),
        SocksMessage::Socks5InitialResponse { method } => {
            socks5_initial_response(&mut out, *method)
        }
        SocksMessage::Socks5PasswordAuthRequest { username, password } => {
            socks5_password_auth_request(&mut out, username, password.value())
        }
        SocksMessage::Socks5PasswordAuthResponse { status } => {
            socks5_password_auth_response(&mut out, *status)
        }
        SocksMessage::Socks5PrivateAuthRequest { token } => {
            socks5_private_auth_request(&mut out, token.value())
        }
        SocksMessage::Socks5PrivateAuthResponse { status } => {
            socks5_private_auth_response(&mut out, *status)
        }
        SocksMessage::Socks5GssapiMessage {
            message_type,
            token,
        } => socks5_gssapi_message(&mut out, *message_type, token),
        SocksMessage::Socks5CommandRequest {
            command_type,
            address,
            port,
        } => socks5_command_request(&mut out, *command_type, address, *port),
        SocksMessage::Socks5CommandResponse {
            status,
            address,
            port,
        } => socks5_command_response(&mut out, *status, address, *port),
    }?;
    Ok(out)
}

fn socks4_command_request(
    out: &mut BytesMut,
    command_type: SocksCommandType,
    address: &SocksAddress,
    port: u16,
    user_id: &str,
) -> io::Result<()> {
    if port == 0 {
        return Err(invalid("port may not be 0"));
    }
    out.put_u8(4);
    out.put_u8(command_type.code());
    out.put_u16(port);
    match address {
        SocksAddress::Ipv4(ip) => {
            out.put_slice(&ip.octets());
            put_c_string(out, "user_id", user_id)?;
        }
        SocksAddress::Host(host) => {
            out.put_slice(&[0, 0, 0, 1]);
            put_c_string(out, "user_id", user_id)?;
            put_c_string(out, "address", &ascii_host(host).map_err(invalid)?)?;
        }
        SocksAddress::Ipv6(_) => return Err(invalid("SOCKS4 supports only IPv4 and host names")),
    }
    Ok(())
}

fn socks4_command_response(
    out: &mut BytesMut,
    status: Socks4ResponseStatus,
    address: Ipv4Addr,
    port: u16,
) -> io::Result<()> {
    out.put_u8(0);
    out.put_u8(status.code());
    out.put_u16(port);
    out.put_slice(&address.octets());
    Ok(())
}

fn socks5_initial_request(out: &mut BytesMut, methods: &[Authentication]) -> io::Result<()> {
    out.put_u8(5);
    // RFC 1928 has at least one method
    if methods.is_empty() {
        return Err(invalid("methods may not be empty"));
    }
    let codes: Vec<u8> = methods.iter().map(|method| method.code()).collect();
    put_prefixed(out, "methods", &codes)
}

fn socks5_initial_response(out: &mut BytesMut, method: Authentication) -> io::Result<()> {
    out.put_u8(5);
    out.put_u8(method.code());
    Ok(())
}

fn socks5_password_auth_request(
    out: &mut BytesMut,
    username: &[u8],
    password: &[u8],
) -> io::Result<()> {
    // RFC 1929 allows any bytes, from 1 to 255 of them
    for (field, value) in [("username", username), ("password", password)] {
        if value.is_empty() {
            return Err(invalid(format!("{field} may not be empty")));
        }
    }
    out.put_u8(1);
    put_prefixed(out, "username", username)?;
    put_prefixed(out, "password", password)
}

fn socks5_password_auth_response(
    out: &mut BytesMut,
    status: authentication::Status,
) -> io::Result<()> {
    out.put_u8(1);
    out.put_u8(status.code());
    Ok(())
}

fn socks5_private_auth_request(out: &mut BytesMut, token: &[u8]) -> io::Result<()> {
    out.put_u8(1);
    put_prefixed(out, "token", token)
}

fn socks5_private_auth_response(
    out: &mut BytesMut,
    status: authentication::Status,
) -> io::Result<()> {
    out.put_u8(1);
    out.put_u8(status.code());
    Ok(())
}

fn socks5_gssapi_message(
    out: &mut BytesMut,
    message_type: gssapi::MessageType,
    token: &[u8],
) -> io::Result<()> {
    if let gssapi::MessageType::Unknown(code) = message_type {
        return Err(invalid(format!(
            "GSS-API message type {code} is not supported"
        )));
    }
    let length = u16::try_from(token.len())
        .map_err(|_| invalid(format!("token may not be longer than {} bytes", u16::MAX)))?;
    out.reserve(4 + token.len());
    out.put_u8(1);
    out.put_u8(message_type.code());
    // An abort has no length and no token
    if message_type != gssapi::MessageType::Abort {
        out.put_u16(length);
        out.put_slice(token);
    }
    Ok(())
}

fn socks5_command_request(
    out: &mut BytesMut,
    command_type: SocksCommandType,
    address: &SocksAddress,
    port: u16,
) -> io::Result<()> {
    out.put_u8(5);
    out.put_u8(command_type.code());
    out.put_u8(0); // RSV
    put_address(out, address)?;
    out.put_u16(port);
    Ok(())
}

fn socks5_command_response(
    out: &mut BytesMut,
    status: Socks5ResponseStatus,
    address: &SocksAddress,
    port: u16,
) -> io::Result<()> {
    out.put_u8(5);
    out.put_u8(status.code());
    out.put_u8(0); // RSV
    put_address(out, address)?;
    out.put_u16(port);
    Ok(())
}
