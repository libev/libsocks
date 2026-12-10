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

use crate::utils::codec::MAX_FIELD_LENGTH;
use std::fmt;

/// The bytes could not be decoded as a SOCKS message.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecoderError {
    /// The version field holds a version that is not supported.
    UnsupportedVersion {
        /// The name of the version field, such as `protocol` or `authentication`.
        name: &'static str,
        /// The value of the version field.
        version: u8,
    },
    /// The address type is not supported.
    UnsupportedAddressType {
        /// The code of the address type.
        code: u8,
    },
    /// A field is longer than 255 bytes.
    FieldTooLong {
        /// The name of the field.
        field: &'static str,
    },
    /// A field holds a value that is not valid, such as the port `0`.
    InvalidValue {
        /// Describes the value.
        message: String,
    },
}

impl fmt::Display for DecoderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion { name, version } => {
                write!(f, "{name} version {version} is not supported")
            }
            Self::UnsupportedAddressType { code } => {
                write!(f, "address type {code} is not supported")
            }
            Self::FieldTooLong { field } => {
                write!(f, "{field} may not be longer than {MAX_FIELD_LENGTH} bytes")
            }
            Self::InvalidValue { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for DecoderError {}

impl From<DecoderError> for std::io::Error {
    fn from(error: DecoderError) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display() {
        let error = DecoderError::UnsupportedVersion {
            name: "protocol",
            version: 6,
        };
        assert_eq!(error.to_string(), "protocol version 6 is not supported");
        let error = DecoderError::UnsupportedAddressType { code: 9 };
        assert_eq!(error.to_string(), "address type 9 is not supported");
        let error = DecoderError::FieldTooLong { field: "user_id" };
        assert_eq!(
            error.to_string(),
            "user_id may not be longer than 255 bytes"
        );
        let error = DecoderError::InvalidValue {
            message: String::from("x"),
        };
        assert_eq!(error.to_string(), "x");
        let error: std::io::Error = DecoderError::InvalidValue {
            message: String::from("x"),
        }
        .into();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
