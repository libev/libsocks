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

pub mod authentication;
mod connect_node;
pub mod gssapi;
mod secret;

pub use authentication::Authentication;
pub(crate) use connect_node::ConnectNode;
pub use gssapi::{PrivacyLevel, SecurityContext};
pub use secret::Secret;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display() {
        assert_eq!(Authentication::Password.to_string(), "PASSWORD(2)");
        assert_eq!(
            Authentication::from_code(0x80),
            Authentication::Private(0x80)
        );
        assert_eq!(
            Authentication::Private(0x80).to_string(),
            "PRIVATE_128(128)"
        );
        assert_eq!(Authentication::from_code(0x10).to_string(), "UNKNOWN(16)");
        assert_eq!(PrivacyLevel::from_code(0x02), PrivacyLevel::Confidentiality);
        assert_eq!(PrivacyLevel::from_code(0x04).to_string(), "UNKNOWN(4)");
        assert_eq!(
            gssapi::MessageType::from_code(0xFF),
            gssapi::MessageType::Abort
        );
        assert_eq!(
            gssapi::MessageType::Encapsulation.to_string(),
            "ENCAPSULATION(3)"
        );
    }
}
