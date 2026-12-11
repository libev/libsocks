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

use crate::interactions::{PrivacyLevel, SecurityContext, gssapi};
use crate::requests::SocksMessage;
use crate::utils::codec::{socks_message_decoder, socks_message_encoder};
use bytes::{Buf, Bytes, BytesMut};
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

// The data in one message, so that the token stays below the limit of 65535 bytes
const MAX_CHUNK_SIZE: usize = 1 << 15;

pub(crate) type ContextFactory = dyn Fn() -> io::Result<Box<dyn SecurityContext>> + Send + Sync;

/// The security context of a connection, shared by the handshake, the channel of the client and the channel of the
/// destination.
#[derive(Clone)]
pub(crate) struct SharedContext {
    context: Arc<Mutex<Box<dyn SecurityContext>>>,
}

impl SharedContext {
    pub(crate) fn new(context: Box<dyn SecurityContext>) -> Self {
        Self {
            context: Arc::new(Mutex::new(context)),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Box<dyn SecurityContext>> {
        self.context.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The message of the protection level, which is protected with integrity only.
    pub(crate) fn encode_privacy_level(
        &self,
        privacy_level: PrivacyLevel,
    ) -> io::Result<SocksMessage> {
        let token = self.lock().encrypt(false, &[privacy_level.code()])?;
        Ok(SocksMessage::Socks5GssapiMessage {
            message_type: gssapi::MessageType::Protection,
            token,
        })
    }

    /// The protection level of a message of the remote side.
    pub(crate) fn privacy_level(&self, token: &[u8]) -> io::Result<PrivacyLevel> {
        match self.lock().decrypt(token)?[..] {
            [code] => Ok(PrivacyLevel::from_code(code)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the protection level is not one byte",
            )),
        }
    }
}

impl fmt::Debug for SharedContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedContext").finish_non_exhaustive()
    }
}

/// Protects the messages of a connection once the protection level is agreed.
#[derive(Clone, Debug)]
pub(crate) struct Wrapper {
    context: SharedContext,
    confidential: bool,
}

impl Wrapper {
    pub(crate) fn new(context: SharedContext, privacy_level: PrivacyLevel) -> Self {
        Self {
            context,
            confidential: privacy_level.is_encrypted(),
        }
    }

    /// Protects the data, in one message for each chunk.
    pub(crate) fn encrypt(&self, data: &[u8]) -> io::Result<BytesMut> {
        let mut out = BytesMut::new();
        for chunk in data.chunks(MAX_CHUNK_SIZE) {
            let token = self.context.lock().encrypt(self.confidential, chunk)?;
            let message = SocksMessage::Socks5GssapiMessage {
                message_type: gssapi::MessageType::Encapsulation,
                token,
            };
            out.unsplit(socks_message_encoder::handle(&message)?);
        }
        Ok(out)
    }

    /// Returns the data of the complete messages at the start of the buffer, and leaves the rest of the bytes in it.
    pub(crate) fn decrypt(&self, buffer: &mut BytesMut) -> io::Result<BytesMut> {
        let mut data = BytesMut::new();
        let mut input = &buffer[..];
        while let Some((message_type, token)) = socks_message_decoder::message(&mut input)? {
            if message_type != gssapi::MessageType::Encapsulation {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected message: {message_type:?}"),
                ));
            }
            let message = self.context.lock().decrypt(token)?;
            // The first message is moved, not copied
            if data.is_empty() {
                data = BytesMut::from(Bytes::from(message));
            } else {
                data.extend_from_slice(&message);
            }
        }
        let length = buffer.len() - input.len();
        buffer.advance(length);
        Ok(data)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A context that is established after one token of each side, and that marks the protected messages.
    #[derive(Default)]
    pub(crate) struct MarkedContext {
        pub(crate) steps: usize,
    }

    impl SecurityContext for MarkedContext {
        fn process(&mut self, token: Option<&[u8]>) -> io::Result<Option<Vec<u8>>> {
            self.steps += 1;
            match token {
                None => Ok(Some(b"client".to_vec())),
                Some(b"client") => Ok(Some(b"server".to_vec())),
                Some(b"server") => Ok(None),
                Some(_) => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "wrong token",
                )),
            }
        }

        fn is_ready(&self) -> bool {
            self.steps > 0
        }

        fn encrypt(&mut self, confidential: bool, message: &[u8]) -> io::Result<Vec<u8>> {
            let mark = if confidential { b'c' } else { b'i' };
            Ok([&[mark], message].concat())
        }

        fn decrypt(&mut self, token: &[u8]) -> io::Result<Vec<u8>> {
            match token.split_first() {
                Some((b'c' | b'i', message)) => Ok(message.to_vec()),
                _ => Err(io::Error::new(io::ErrorKind::InvalidData, "not protected")),
            }
        }
    }

    #[test]
    fn encrypts_and_decrypts() {
        let context = SharedContext::new(Box::new(MarkedContext::default()));
        let wrapper = Wrapper::new(context.clone(), PrivacyLevel::Confidentiality);
        let data = vec![7; MAX_CHUNK_SIZE + 1];
        let encrypted = wrapper.encrypt(&data).unwrap();
        // Two messages, each with a mark
        assert_eq!(encrypted.len(), 2 * 4 + 2 + data.len());
        assert_eq!(&encrypted[..5], &[0x01, 0x03, 0x80, 0x01, b'c']);
        // Only the complete messages are read
        let mut buffer = BytesMut::from(&encrypted[..encrypted.len() - 1]);
        assert_eq!(wrapper.decrypt(&mut buffer).unwrap().len(), MAX_CHUNK_SIZE);
        buffer.extend_from_slice(&encrypted[encrypted.len() - 1..]);
        assert_eq!(&wrapper.decrypt(&mut buffer).unwrap()[..], &[7]);
        assert!(buffer.is_empty());
        // Both messages at once
        let mut buffer = encrypted.clone();
        assert_eq!(&wrapper.decrypt(&mut buffer).unwrap()[..], &data[..]);
        assert!(buffer.is_empty());
        // The protection level
        let message = context
            .encode_privacy_level(PrivacyLevel::Integrity)
            .unwrap();
        assert_eq!(
            message,
            SocksMessage::Socks5GssapiMessage {
                message_type: gssapi::MessageType::Protection,
                token: vec![b'i', 1]
            }
        );
        assert_eq!(
            context.privacy_level(&[b'i', 2]).unwrap(),
            PrivacyLevel::Confidentiality
        );
        assert!(context.privacy_level(&[b'i', 2, 3]).is_err());
        // Another message
        let mut abort = BytesMut::from(&[0x01, 0xff][..]);
        assert!(wrapper.decrypt(&mut abort).is_err());
    }
}
