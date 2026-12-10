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
use crate::utils::io_util::{put_address, put_prefixed};
use bytes::{BufMut, BytesMut};
use std::io;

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
        SocksMessage::Socks5InitialRequest { methods } => socks5_initial_request(&mut out, methods),
        SocksMessage::Socks5InitialResponse { method } => {
            socks5_initial_response(&mut out, *method)
        }
        SocksMessage::Socks5PasswordAuthRequest { username, password } => {
            socks5_password_auth_request(&mut out, username, password)
        }
        SocksMessage::Socks5PasswordAuthResponse { status } => {
            socks5_password_auth_response(&mut out, *status)
        }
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
    username: &str,
    password: &str,
) -> io::Result<()> {
    // ASCII only. The message does not tell the value, it may be a password
    for (field, value) in [("username", username), ("password", password)] {
        if !value.is_ascii() {
            return Err(invalid(format!("{field} must be ASCII")));
        }
    }
    out.put_u8(1);
    put_prefixed(out, "username", username.as_bytes())?;
    put_prefixed(out, "password", password.as_bytes())
}

fn socks5_password_auth_response(
    out: &mut BytesMut,
    status: authentication::Status,
) -> io::Result<()> {
    out.put_u8(1);
    out.put_u8(status.code());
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
