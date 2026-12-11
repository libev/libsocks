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
use crate::errors::DecoderError;
use crate::interactions::*;
use crate::requests::*;
use crate::utils::io_util::{address, c_string, check_version, host_address, take};
use bytes::{Buf, TryGetError};
use std::net::Ipv4Addr;

/// Why a message could not be decoded, so that `?` works for both cases inside the decoder.
#[derive(Debug)]
pub(crate) enum ReadError {
    /// The buffer ends before the message does, more bytes are needed.
    Incomplete,
    /// The bytes are not a valid message.
    Invalid(DecoderError),
}

impl From<DecoderError> for ReadError {
    fn from(error: DecoderError) -> Self {
        Self::Invalid(error)
    }
}

impl From<TryGetError> for ReadError {
    fn from(_: TryGetError) -> Self {
        Self::Incomplete
    }
}

/// Decodes a single message, the one that the specified status expects, from the start of the buffer.
///
/// Returns the message and the number of bytes it took, or `None` if more bytes are needed. Fails with a
/// [`DecoderError`] if the bytes are not a valid message.
pub fn handle(
    status: ConnectionStatus,
    buffer: &[u8],
) -> Result<Option<(SocksMessage, usize)>, DecoderError> {
    let mut input = buffer;
    match handle_internally(status, &mut input) {
        Ok(message) => Ok(Some((message, buffer.len() - input.remaining()))),
        Err(ReadError::Incomplete) => Ok(None),
        Err(ReadError::Invalid(error)) => Err(error),
    }
}

fn handle_internally(
    status: ConnectionStatus,
    input: &mut &[u8],
) -> Result<SocksMessage, ReadError> {
    match status {
        ConnectionStatus::InitialRequest => initial_request(input),
        ConnectionStatus::Socks4CommandRequest => socks4_command_request(input),
        ConnectionStatus::Socks4CommandResponse => socks4_command_response(input),
        ConnectionStatus::Socks5InitialRequest => socks5_initial_request(input),
        ConnectionStatus::Socks5InitialResponse => socks5_initial_response(input),
        ConnectionStatus::Socks5PasswordAuthRequest => socks5_password_auth_request(input),
        ConnectionStatus::Socks5PasswordAuthResponse => socks5_password_auth_response(input),
        ConnectionStatus::Socks5PrivateAuthRequest => socks5_private_auth_request(input),
        ConnectionStatus::Socks5PrivateAuthResponse => socks5_private_auth_response(input),
        ConnectionStatus::Socks5GssapiMessage => socks5_gssapi_message(input),
        ConnectionStatus::Socks5CommandRequest => socks5_command_request(input),
        ConnectionStatus::Socks5CommandResponse => socks5_command_response(input),
    }
}

// The first byte of the first request tells the version, and so which request it is
fn initial_request(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    match input
        .first()
        .map(|&version| SocksVersion::from_code(version))
    {
        None => Err(ReadError::Incomplete),
        Some(SocksVersion::Socks4a) => socks4_command_request(input),
        Some(SocksVersion::Socks5) => socks5_initial_request(input),
        Some(SocksVersion::Unknown) => Err(DecoderError::UnsupportedVersion {
            name: "protocol",
            version: input[0],
        }
        .into()),
    }
}

fn socks4_command_request(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 4, "protocol")?;
    let command_type = SocksCommandType::from_code(input.try_get_u8()?);
    let port = input.try_get_u16()?;
    if port == 0 {
        return Err(DecoderError::InvalidValue {
            message: String::from("port may not be 0"),
        }
        .into());
    }
    let ip = Ipv4Addr::from(input.try_get_u32()?);
    let user_id = c_string(input, "user_id")?;
    // Check for the SOCKS4a protocol marker 0.0.0.x, where x is not 0. The host name follows the user ID
    let octets = ip.octets();
    let address = if octets[..3] == [0, 0, 0] && octets[3] != 0 {
        host_address(c_string(input, "address")?)?
    } else {
        SocksAddress::Ipv4(ip)
    };
    Ok(SocksMessage::Socks4CommandRequest {
        command_type,
        address,
        port,
        user_id,
    })
}

fn socks4_command_response(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 0, "reply")?;
    let status = Socks4ResponseStatus::from_code(input.try_get_u8()?);
    let port = input.try_get_u16()?;
    let address = Ipv4Addr::from(input.try_get_u32()?);
    Ok(SocksMessage::Socks4CommandResponse {
        status,
        address,
        port,
    })
}

fn socks5_initial_request(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 5, "protocol")?;
    let count = input.try_get_u8()? as usize;
    // RFC 1928 has at least one method
    if count == 0 {
        return Err(DecoderError::InvalidValue {
            message: String::from("methods may not be empty"),
        }
        .into());
    }
    let methods = take(input, count)?
        .iter()
        .map(|&method| Authentication::from_code(method))
        .collect();
    Ok(SocksMessage::Socks5InitialRequest { methods })
}

fn socks5_initial_response(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 5, "protocol")?;
    Ok(SocksMessage::Socks5InitialResponse {
        method: Authentication::from_code(input.try_get_u8()?),
    })
}

fn socks5_password_auth_request(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 1, "authentication")?;
    let username = credential(input, "username")?;
    let password = Secret::new(credential(input, "password")?);
    Ok(SocksMessage::Socks5PasswordAuthRequest { username, password })
}

// RFC 1929 allows any bytes, from 1 to 255 of them
fn credential(input: &mut &[u8], field: &str) -> Result<Vec<u8>, ReadError> {
    let length = input.try_get_u8()? as usize;
    if length == 0 {
        return Err(DecoderError::InvalidValue {
            message: format!("{field} may not be empty"),
        }
        .into());
    }
    Ok(take(input, length)?.to_vec())
}

fn socks5_password_auth_response(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 1, "authentication")?;
    Ok(SocksMessage::Socks5PasswordAuthResponse {
        status: authentication::Status::from_code(input.try_get_u8()?),
    })
}

fn socks5_private_auth_request(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 1, "authentication")?;
    let length = input.try_get_u8()? as usize;
    Ok(SocksMessage::Socks5PrivateAuthRequest {
        token: Secret::new(take(input, length)?.to_vec()),
    })
}

fn socks5_private_auth_response(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 1, "authentication")?;
    Ok(SocksMessage::Socks5PrivateAuthResponse {
        status: authentication::Status::from_code(input.try_get_u8()?),
    })
}

/// Decodes a single GSS-API message from the start of the input, without a copy of its token, and moves the input
/// past it.
///
/// Returns the type and the token, or `None` if more bytes are needed; the input is then left as it is.
pub(crate) fn message<'a>(
    input: &mut &'a [u8],
) -> Result<Option<(gssapi::MessageType, &'a [u8])>, DecoderError> {
    let mut rest = *input;
    match token(&mut rest) {
        Ok(message) => {
            *input = rest;
            Ok(Some(message))
        }
        Err(ReadError::Incomplete) => Ok(None),
        Err(ReadError::Invalid(error)) => Err(error),
    }
}

fn token<'a>(input: &mut &'a [u8]) -> Result<(gssapi::MessageType, &'a [u8]), ReadError> {
    check_version(input, 1, "authentication")?;
    let message_type = gssapi::MessageType::from_code(input.try_get_u8()?);
    let token = match message_type {
        // An abort has no length and no token
        gssapi::MessageType::Abort => &[][..],
        gssapi::MessageType::Unknown(code) => {
            return Err(DecoderError::InvalidValue {
                message: format!("GSS-API message type {code} is not supported"),
            }
            .into());
        }
        _ => {
            let length = input.try_get_u16()? as usize;
            take(input, length)?
        }
    };
    Ok((message_type, token))
}

fn socks5_gssapi_message(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    let (message_type, token) = token(input)?;
    Ok(SocksMessage::Socks5GssapiMessage {
        message_type,
        token: token.to_vec(),
    })
}

fn socks5_command_request(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 5, "protocol")?;
    let command_type = SocksCommandType::from_code(input.try_get_u8()?);
    input.try_get_u8()?; // RSV
    let address = address(input)?;
    let port = input.try_get_u16()?;
    Ok(SocksMessage::Socks5CommandRequest {
        command_type,
        address,
        port,
    })
}

fn socks5_command_response(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 5, "protocol")?;
    let status = Socks5ResponseStatus::from_code(input.try_get_u8()?);
    input.try_get_u8()?; // RSV
    let address = address(input)?;
    let port = input.try_get_u16()?;
    Ok(SocksMessage::Socks5CommandResponse {
        status,
        address,
        port,
    })
}
