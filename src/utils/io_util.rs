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

use super::helpers::invalid;
use crate::entities::{AddressType, SocksAddress};
use crate::errors::DecoderError;
use crate::utils::codec::MAX_FIELD_LENGTH;
use crate::utils::codec::socks_message_decoder::ReadError;
use bytes::{Buf, BufMut, BytesMut};
use std::borrow::Cow;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) fn take<'a>(input: &mut &'a [u8], length: usize) -> Result<&'a [u8], ReadError> {
    let (bytes, rest) = input
        .split_at_checked(length)
        .ok_or(ReadError::Incomplete)?;
    *input = rest;
    Ok(bytes)
}

pub(crate) fn check_version(
    input: &mut &[u8],
    expected: u8,
    name: &'static str,
) -> Result<(), ReadError> {
    match input.try_get_u8()? {
        version if version == expected => Ok(()),
        version => Err(DecoderError::UnsupportedVersion { name, version }.into()),
    }
}

fn string(input: &mut &[u8], length: usize, field: &str) -> Result<String, ReadError> {
    String::from_utf8(take(input, length)?.to_vec()).map_err(|_| {
        DecoderError::InvalidValue {
            message: format!("{field} must be valid UTF-8"),
        }
        .into()
    })
}

pub(crate) fn unpack_string(input: &mut &[u8], field: &str) -> Result<String, ReadError> {
    let length = input.try_get_u8()? as usize;
    string(input, length, field)
}

pub(crate) fn c_string(input: &mut &[u8], field: &'static str) -> Result<String, ReadError> {
    match input
        .iter()
        .take(MAX_FIELD_LENGTH + 1)
        .position(|&byte| byte == 0)
    {
        Some(length) => {
            let value = string(input, length, field)?;
            // Skip the NUL
            input.advance(1);
            Ok(value)
        }
        None if input.len() > MAX_FIELD_LENGTH => Err(DecoderError::FieldTooLong { field }.into()),
        None => Err(ReadError::Incomplete),
    }
}

pub(crate) fn address(input: &mut &[u8]) -> Result<SocksAddress, ReadError> {
    match AddressType::from_code(input.try_get_u8()?) {
        AddressType::Ipv4 => Ok(SocksAddress::Ipv4(Ipv4Addr::from(input.try_get_u32()?))),
        AddressType::Host => host_address(unpack_string(input, "address")?),
        AddressType::Ipv6 => Ok(SocksAddress::Ipv6(Ipv6Addr::from(input.try_get_u128()?))),
        kind => Err(DecoderError::UnsupportedAddressType { code: kind.code() }.into()),
    }
}

pub(crate) fn ascii_host(host: &str) -> Result<Cow<'_, str>, String> {
    if host.is_ascii() {
        return Ok(Cow::Borrowed(host));
    }
    idna::domain_to_ascii(host)
        .map(Cow::Owned)
        .map_err(|_| format!("{host} is not a valid host name"))
}

pub(crate) fn host_address(host: String) -> Result<SocksAddress, ReadError> {
    match ascii_host(&host).map_err(|message| DecoderError::InvalidValue { message })? {
        Cow::Borrowed(_) => Ok(SocksAddress::Host(host)),
        Cow::Owned(ascii) => Ok(SocksAddress::Host(ascii)),
    }
}

pub(crate) fn put_prefixed(out: &mut BytesMut, field: &str, bytes: &[u8]) -> io::Result<()> {
    let length = u8::try_from(bytes.len()).map_err(|_| {
        invalid(format!(
            "{field} may not be longer than {MAX_FIELD_LENGTH} bytes"
        ))
    })?;
    out.put_u8(length);
    out.put_slice(bytes);
    Ok(())
}

pub(crate) fn put_c_string(out: &mut BytesMut, field: &str, value: &str) -> io::Result<()> {
    // SOCKS4 uses NUL bytes as field delimiters
    if value.contains('\0') {
        return Err(invalid(format!("{field} may not contain a zero byte")));
    }
    if value.len() > MAX_FIELD_LENGTH {
        return Err(invalid(format!(
            "{field} may not be longer than {MAX_FIELD_LENGTH} bytes"
        )));
    }
    out.put_slice(value.as_bytes());
    out.put_u8(0);
    Ok(())
}

pub(crate) fn put_address(out: &mut BytesMut, address: &SocksAddress) -> io::Result<()> {
    out.put_u8(address.address_type().code());
    match address {
        SocksAddress::Ipv4(ip) => out.put_slice(&ip.octets()),
        // The length of the host in ASCII, as it is sent
        SocksAddress::Host(host) => put_prefixed(
            out,
            "address",
            ascii_host(host).map_err(invalid)?.as_bytes(),
        )?,
        SocksAddress::Ipv6(ip) => out.put_slice(&ip.octets()),
    }
    Ok(())
}
