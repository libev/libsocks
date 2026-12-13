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
use crate::requests::{ConnectionStatus, SocksMessage};
use crate::utils::codec::{socks_message_decoder, socks_message_encoder};
use bytes::{Buf, BytesMut};
use std::io;

/// Joins the decoder and the encoder: keeps the bytes that came until a complete message is there.
#[derive(Clone, Debug, Default)]
pub(crate) struct SocksMessageHandler {
    buffer: BytesMut,
}

impl SocksMessageHandler {
    pub(crate) fn receive(&mut self, data: BytesMut) {
        self.buffer.unsplit(data);
    }

    /// The message that the `status` expects, or `None` if more bytes are needed.
    pub(crate) fn decode(
        &mut self,
        status: ConnectionStatus,
    ) -> Result<Option<SocksMessage>, DecoderError> {
        match socks_message_decoder::handle(status, &self.buffer) {
            Ok(Some((message, length))) => {
                self.buffer.advance(length);
                Ok(Some(message))
            }
            Ok(None) => Ok(None),
            Err(cause) => {
                // Nothing is read after a failure
                self.buffer.clear();
                Err(cause)
            }
        }
    }

    pub(crate) fn encode(&self, message: &SocksMessage) -> io::Result<BytesMut> {
        socks_message_encoder::handle(message)
    }

    pub(crate) fn has_remaining(&self) -> bool {
        !self.buffer.is_empty()
    }

    /// The bytes that came after the handshake.
    pub(crate) fn take_remaining(&mut self) -> BytesMut {
        self.buffer.split()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::EntityBuilder;
    use crate::interactions::Authentication;

    #[test]
    fn keeps_the_bytes_until_a_message_is_there() {
        let mut handler = SocksMessageHandler::default();
        handler.receive(BytesMut::from(&b"\x05\x02\x00"[..]));
        assert_eq!(
            handler.decode(ConnectionStatus::Socks5InitialRequest),
            Ok(None)
        );
        handler.receive(BytesMut::from(&b"\x02GET"[..]));
        let request = EntityBuilder::socks5_initial_request(vec![
            Authentication::Missing,
            Authentication::Password,
        ]);
        assert_eq!(
            handler.decode(ConnectionStatus::Socks5InitialRequest),
            Ok(Some(request))
        );
        assert!(handler.has_remaining());
        assert_eq!(&handler.take_remaining()[..], b"GET");
        assert!(!handler.has_remaining());
    }

    #[test]
    fn discards_the_bytes_after_a_failure() {
        let mut handler = SocksMessageHandler::default();
        handler.receive(BytesMut::from(&b"\x02\x03abcGET"[..]));
        let error = handler
            .decode(ConnectionStatus::Socks5PrivateAuthRequest)
            .unwrap_err();
        assert!(
            matches!(error, DecoderError::UnsupportedVersion { .. }),
            "{error:?}"
        );
        assert!(!handler.has_remaining());
    }
}
