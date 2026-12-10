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

// The options of the handlers are checked when they are set

use crate::utils::codec::MAX_FIELD_LENGTH;
use std::io;

pub(crate) fn not_longer(field: &str, length: usize) -> io::Result<()> {
    if length > MAX_FIELD_LENGTH {
        let message = format!("{field} may not be longer than {MAX_FIELD_LENGTH} bytes");
        return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
    }
    Ok(())
}

pub(crate) fn check_ascii(field: &str, value: &str) -> io::Result<()> {
    if !value.is_ascii() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{field} must be ASCII"),
        ));
    }
    Ok(())
}
