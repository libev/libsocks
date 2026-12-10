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

use crate::errors::DecoderError;
use crate::interactions::*;
use crate::requests::*;
use crate::utils::io_util::{address, check_version, prefixed_string, take};
use bytes::{Buf, TryGetError};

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
        ConnectionStatus::Socks5InitialRequest => socks5_initial_request(input),
        ConnectionStatus::Socks5InitialResponse => socks5_initial_response(input),
        ConnectionStatus::Socks5PasswordAuthRequest => socks5_password_auth_request(input),
        ConnectionStatus::Socks5PasswordAuthResponse => socks5_password_auth_response(input),
        ConnectionStatus::Socks5CommandRequest => socks5_command_request(input),
        ConnectionStatus::Socks5CommandResponse => socks5_command_response(input),
    }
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
    let username = prefixed_string(input, "username")?;
    let password = prefixed_string(input, "password")?;
    Ok(SocksMessage::Socks5PasswordAuthRequest { username, password })
}

fn socks5_password_auth_response(input: &mut &[u8]) -> Result<SocksMessage, ReadError> {
    check_version(input, 1, "authentication")?;
    Ok(SocksMessage::Socks5PasswordAuthResponse {
        status: authentication::Status::from_code(input.try_get_u8()?),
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
