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

use bytes::BytesMut;
use libev_socks::entities::*;
use libev_socks::errors::*;
use libev_socks::handle;
use libev_socks::interactions::*;
use libev_socks::requests::*;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

fn decode(
    status: ConnectionStatus,
    bytes: &[u8],
) -> Result<Option<(SocksMessage, usize)>, DecoderError> {
    handle::decode(status, bytes)
}

fn encode(message: &SocksMessage, out: &mut BytesMut) -> io::Result<()> {
    out.unsplit(handle::encode(message)?);
    Ok(())
}

fn round_trip(status: ConnectionStatus, message: SocksMessage, bytes: &[u8]) {
    let mut out = BytesMut::new();
    encode(&message, &mut out).unwrap();
    assert_eq!(&out[..], bytes);
    for end in 0..bytes.len() {
        assert!(
            matches!(decode(status, &bytes[..end]), Ok(None)),
            "{status:?} decoded from {end} bytes"
        );
    }
    let (decoded, length) = decode(status, bytes).unwrap().unwrap();
    assert_eq!((decoded, length), (message, bytes.len()));
}

#[test]
fn socks4() {
    round_trip(
        ConnectionStatus::Socks4CommandRequest,
        SocksMessage::Socks4CommandRequest {
            command_type: SocksCommandType::Connect,
            address: SocksAddress::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            port: 80,
            user_id: "ada".into(),
        },
        b"\x04\x01\x00\x50\x0a\x00\x00\x01ada\x00",
    );
    round_trip(
        ConnectionStatus::Socks4CommandRequest,
        SocksMessage::Socks4CommandRequest {
            command_type: SocksCommandType::Bind,
            address: SocksAddress::Host("abc.test".into()),
            port: 443,
            user_id: String::new(),
        },
        b"\x04\x02\x01\xbb\x00\x00\x00\x01\x00abc.test\x00",
    );
    round_trip(
        ConnectionStatus::Socks4CommandResponse,
        SocksMessage::Socks4CommandResponse {
            status: Socks4ResponseStatus::Success,
            address: Ipv4Addr::LOCALHOST,
            port: 1080,
        },
        b"\x00\x5a\x04\x38\x7f\x00\x00\x01",
    );
}

#[test]
fn socks5() {
    round_trip(
        ConnectionStatus::Socks5InitialRequest,
        SocksMessage::Socks5InitialRequest {
            methods: vec![Authentication::Missing, Authentication::Password],
        },
        b"\x05\x02\x00\x02",
    );
    round_trip(
        ConnectionStatus::Socks5InitialResponse,
        SocksMessage::Socks5InitialResponse {
            method: Authentication::Password,
        },
        b"\x05\x02",
    );
    round_trip(
        ConnectionStatus::Socks5PasswordAuthRequest,
        SocksMessage::Socks5PasswordAuthRequest {
            username: "ada".into(),
            password: Secret::new("pw".into()),
        },
        b"\x01\x03ada\x02pw",
    );
    round_trip(
        ConnectionStatus::Socks5PasswordAuthResponse,
        SocksMessage::Socks5PasswordAuthResponse {
            status: authentication::Status::Failure,
        },
        b"\x01\xff",
    );
    round_trip(
        ConnectionStatus::Socks5PrivateAuthRequest,
        SocksMessage::Socks5PrivateAuthRequest {
            token: Secret::new(vec![1, 2, 3]),
        },
        b"\x01\x03\x01\x02\x03",
    );
    round_trip(
        ConnectionStatus::Socks5CommandRequest,
        SocksMessage::Socks5CommandRequest {
            command_type: SocksCommandType::Connect,
            address: SocksAddress::Host("abc.test".into()),
            port: 80,
        },
        b"\x05\x01\x00\x03\x08abc.test\x00\x50",
    );
    round_trip(
        ConnectionStatus::Socks5CommandResponse,
        SocksMessage::Socks5CommandResponse {
            status: Socks5ResponseStatus::Success,
            address: SocksAddress::Ipv6(Ipv6Addr::LOCALHOST),
            port: 1,
        },
        b"\x05\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01",
    );
}

#[test]
fn initial_request() {
    let (message, _) = decode(
        ConnectionStatus::InitialRequest,
        b"\x04\x01\x00\x50\x0a\x00\x00\x01\x00",
    )
    .unwrap()
    .unwrap();
    assert!(
        matches!(message, SocksMessage::Socks4CommandRequest { .. }),
        "{message:?}"
    );
    let (message, _) = decode(ConnectionStatus::InitialRequest, b"\x05\x01\x00")
        .unwrap()
        .unwrap();
    assert_eq!(
        message,
        SocksMessage::Socks5InitialRequest {
            methods: vec![Authentication::Missing]
        }
    );
    assert!(matches!(
        decode(ConnectionStatus::InitialRequest, b""),
        Ok(None)
    ));
    let Err(cause) = decode(ConnectionStatus::InitialRequest, b"\x06") else {
        panic!()
    };
    assert!(
        matches!(cause, DecoderError::UnsupportedVersion { .. }),
        "{cause:?}"
    );
}

#[test]
fn idn() {
    let request = |host: &str| SocksMessage::Socks5CommandRequest {
        command_type: SocksCommandType::Connect,
        address: SocksAddress::Host(host.into()),
        port: 80,
    };
    let mut out = BytesMut::new();
    encode(&request("bücher.example"), &mut out).unwrap();
    assert_eq!(
        &out[..],
        b"\x05\x01\x00\x03\x15xn--bcher-kva.example\x00\x50"
    );
    let (decoded, _) = decode(
        ConnectionStatus::Socks5CommandRequest,
        "\x05\x01\x00\x03\x0fbücher.example\x00\x50".as_bytes(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(decoded, request("xn--bcher-kva.example"));
    // An ASCII host name is not changed, not even lowercased
    let mut out = BytesMut::new();
    encode(&request("Abc.Test"), &mut out).unwrap();
    assert_eq!(&out[..], b"\x05\x01\x00\x03\x08Abc.Test\x00\x50");
}

#[test]
fn socks4_port_zero() {
    assert!(
        decode(
            ConnectionStatus::Socks4CommandRequest,
            b"\x04\x01\x00\x00\x0a\x00\x00\x01\x00"
        )
        .is_err()
    );
    let request = SocksMessage::Socks4CommandRequest {
        command_type: SocksCommandType::Connect,
        address: SocksAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 0,
        user_id: String::new(),
    };
    assert!(encode(&request, &mut BytesMut::new()).is_err());
}

#[test]
fn invalid_input() {
    assert!(decode(ConnectionStatus::Socks5InitialRequest, b"\x04\x01\x00").is_err());
    assert!(decode(ConnectionStatus::Socks5CommandRequest, b"\x05\x01\x00\x09").is_err());
    assert!(
        decode(
            ConnectionStatus::Socks4CommandRequest,
            &[&b"\x04\x01\x00\x50\x0a\x00\x00\x01"[..], &[b'a'; 256]].concat()
        )
        .is_err()
    );
    let mut out = BytesMut::new();
    let request = SocksMessage::Socks4CommandRequest {
        command_type: SocksCommandType::Connect,
        address: SocksAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 1,
        user_id: "a\0b".into(),
    };
    assert!(encode(&request, &mut out).is_err());
    let request = SocksMessage::Socks5CommandRequest {
        command_type: SocksCommandType::Connect,
        address: SocksAddress::Host("a".repeat(256)),
        port: 1,
    };
    assert!(encode(&request, &mut out).is_err());
}

fn encoded(message: &SocksMessage) -> Result<BytesMut, io::Error> {
    let mut out = BytesMut::new();
    encode(message, &mut out)?;
    Ok(out)
}

fn decoded(status: ConnectionStatus, message: &SocksMessage) -> SocksMessage {
    let bytes = encoded(message).unwrap();
    let (decoded, length) = decode(status, &bytes).unwrap().unwrap();
    assert_eq!(length, bytes.len());
    decoded
}

fn socks4_request(
    command_type: SocksCommandType,
    address: SocksAddress,
    port: u16,
    user_id: &str,
) -> SocksMessage {
    SocksMessage::Socks4CommandRequest {
        command_type,
        address,
        port,
        user_id: user_id.into(),
    }
}

fn socks5_request(
    command_type: SocksCommandType,
    address: SocksAddress,
    port: u16,
) -> SocksMessage {
    SocksMessage::Socks5CommandRequest {
        command_type,
        address,
        port,
    }
}

fn socks5_response(status: Socks5ResponseStatus, address: SocksAddress, port: u16) -> SocksMessage {
    SocksMessage::Socks5CommandResponse {
        status,
        address,
        port,
    }
}

fn zero_byte(message: &SocksMessage) {
    let error = encoded(message).unwrap_err();
    assert!(
        error.to_string().contains("may not contain a zero byte"),
        "{error}"
    );
}

fn invalid_field_length(message: &SocksMessage) {
    let error = encoded(message).unwrap_err();
    assert!(error.to_string().contains("longer than 255"), "{error}");
}

const PORTS: [u16; 3] = [1, 32769, 65535];

#[test]
fn socks4_command_response_decoder() {
    for status in [
        Socks4ResponseStatus::IdentdAuthFailure,
        Socks4ResponseStatus::IdentdUnreachable,
        Socks4ResponseStatus::RejectedOrFailed,
        Socks4ResponseStatus::Success,
    ] {
        let message = SocksMessage::Socks4CommandResponse {
            status,
            address: Ipv4Addr::UNSPECIFIED,
            port: 0,
        };
        assert_eq!(
            decoded(ConnectionStatus::Socks4CommandResponse, &message),
            message
        );
    }
}

#[test]
fn socks4_command_request_encoder() {
    let ipv4 = SocksAddress::Ipv4(Ipv4Addr::LOCALHOST);
    let host = |host: &str| SocksAddress::Host(host.into());
    assert!(
        encoded(&socks4_request(
            SocksCommandType::Connect,
            ipv4.clone(),
            8008,
            "user"
        ))
        .is_ok()
    );
    assert!(
        encoded(&socks4_request(
            SocksCommandType::Connect,
            host("unix://uds.sock"),
            8008,
            "user"
        ))
        .is_ok()
    );
    zero_byte(&socks4_request(
        SocksCommandType::Connect,
        ipv4,
        8008,
        "use\0r",
    ));
    zero_byte(&socks4_request(
        SocksCommandType::Connect,
        host("unix://uds.sock"),
        8008,
        "use\0r",
    ));
    zero_byte(&socks4_request(
        SocksCommandType::Connect,
        host("unix://uds\0.sock"),
        8008,
        "user",
    ));
}

#[test]
fn socks4_command_request_decoder() {
    for command_type in [SocksCommandType::Bind, SocksCommandType::Connect] {
        for port in PORTS {
            let message = socks4_request(
                command_type,
                SocksAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port,
                "test",
            );
            assert_eq!(
                decoded(ConnectionStatus::Socks4CommandRequest, &message),
                message
            );
        }
    }
}

#[test]
fn initial_request_encoding_accepts_max_number_of_auth_methods() {
    let request = |count| SocksMessage::Socks5InitialRequest {
        methods: vec![Authentication::Password; count],
    };
    assert!(encoded(&request(255)).is_ok());
    invalid_field_length(&request(256));
}

#[test]
fn password_auth_request_encoding_checks_the_length() {
    let request = |username: usize, password: usize| SocksMessage::Socks5PasswordAuthRequest {
        username: vec![b'a'; username],
        password: Secret::new(vec![b'a'; password]),
    };
    assert!(encoded(&request(255, 4)).is_ok());
    assert!(encoded(&request(4, 255)).is_ok());
    invalid_field_length(&request(256, 4));
    invalid_field_length(&request(4, 256));
}

#[test]
fn private_auth_request_encoding_checks_the_length() {
    let request = |length| SocksMessage::Socks5PrivateAuthRequest {
        token: Secret::new(vec![0; length]),
    };
    assert!(encoded(&request(255)).is_ok());
    invalid_field_length(&request(256));
}

#[test]
fn command_request_encoding_checks_the_host_length() {
    let request =
        |host: String| socks5_request(SocksCommandType::Connect, SocksAddress::Host(host), 8080);
    let max = vec!["aaa"; 64].join(".");
    assert_eq!(max.len(), 255);
    assert!(encoded(&request(max)).is_ok());
    // An empty host name is allowed
    assert!(encoded(&request(String::new())).is_ok());
    invalid_field_length(&request("a".repeat(256)));
}

#[test]
fn command_response_encoding_checks_the_host_length() {
    let response = |host: String| {
        socks5_response(
            Socks5ResponseStatus::Success,
            SocksAddress::Host(host),
            8080,
        )
    };
    assert!(encoded(&response(vec!["aaa"; 64].join("."))).is_ok());
    assert!(encoded(&response(String::new())).is_ok());
    invalid_field_length(&response("a".repeat(256)));
}

#[test]
fn unpacking_does_not_fail_the_decoding() {
    assert!(matches!(
        decode(ConnectionStatus::Socks5InitialRequest, &[5, 2, 0]),
        Ok(None)
    ));
    let (message, length) = decode(ConnectionStatus::Socks5InitialRequest, &[5, 2, 0, 1])
        .unwrap()
        .unwrap();
    assert_eq!(length, 4);
    assert_eq!(
        message,
        SocksMessage::Socks5InitialRequest {
            methods: vec![Authentication::Missing, Authentication::Gssapi]
        }
    );
}

const COMMANDS: [SocksCommandType; 3] = [
    SocksCommandType::Bind,
    SocksCommandType::Connect,
    SocksCommandType::UdpAssociate,
];

#[test]
fn command_request_decoder_ipv4() {
    for command_type in COMMANDS {
        for port in PORTS {
            let message =
                socks5_request(command_type, SocksAddress::Ipv4(Ipv4Addr::LOCALHOST), port);
            assert_eq!(
                decoded(ConnectionStatus::Socks5CommandRequest, &message),
                message
            );
        }
    }
}

#[test]
fn command_request_decoder_ipv6() {
    for command_type in COMMANDS {
        for port in PORTS {
            let message =
                socks5_request(command_type, SocksAddress::Ipv6(Ipv6Addr::LOCALHOST), port);
            assert_eq!(
                decoded(ConnectionStatus::Socks5CommandRequest, &message),
                message
            );
        }
    }
}

#[test]
fn command_request_decoder_host() {
    let hosts = [
        "google.com",
        "مثال.إختبار",
        "παράδειγμα.δοκιμή",
        "مثال.آزمایشی",
        "bücher.example",
        "בײַשפּיל.טעסט",
        "例子.测试",
        "例子.測試",
        "उदाहरण.परीक्षा",
        "例え.テスト",
        "실례.테스트",
        "உதாரணம்.பரிட்சை",
    ];
    for command_type in COMMANDS {
        for host in hosts {
            for port in PORTS {
                // The encoder converts the host name to ASCII
                let sent = socks5_request(command_type, SocksAddress::Host(host.into()), port);
                let ascii = idna::domain_to_ascii(host).unwrap();
                let expected = socks5_request(command_type, SocksAddress::Host(ascii), port);
                assert_eq!(
                    decoded(ConnectionStatus::Socks5CommandRequest, &sent),
                    expected,
                    "{host}"
                );
            }
        }
    }
}

const STATUSES: [Socks5ResponseStatus; 9] = [
    Socks5ResponseStatus::AddressUnsupported,
    Socks5ResponseStatus::CommandUnsupported,
    Socks5ResponseStatus::ConnectionRefused,
    Socks5ResponseStatus::Failure,
    Socks5ResponseStatus::Forbidden,
    Socks5ResponseStatus::HostUnreachable,
    Socks5ResponseStatus::NetworkUnreachable,
    Socks5ResponseStatus::Success,
    Socks5ResponseStatus::TtlExpired,
];

#[test]
fn command_response_decoder() {
    // The zero address of each type
    let zero = [
        SocksAddress::Host(String::new()),
        SocksAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
        SocksAddress::Ipv6(Ipv6Addr::UNSPECIFIED),
    ];
    for status in STATUSES {
        for address in &zero {
            let message = socks5_response(status, address.clone(), 0);
            assert_eq!(
                decoded(ConnectionStatus::Socks5CommandResponse, &message),
                message
            );
        }
    }
}

#[test]
fn command_response_decoder_including_host() {
    let hosts = [
        SocksAddress::Ipv4(Ipv4Addr::LOCALHOST),
        SocksAddress::Host("testDomain.com".into()),
        SocksAddress::Ipv6("2001:db8:85a3:42:1000:8a2e:370:7334".parse().unwrap()),
        SocksAddress::Ipv6("1111:111:11:1::1".parse().unwrap()),
    ];
    for status in STATUSES {
        for host in &hosts {
            let message = socks5_response(status, host.clone(), 80);
            assert_eq!(
                decoded(ConnectionStatus::Socks5CommandResponse, &message),
                message
            );
        }
    }
}

#[test]
fn password_auth_request_decoder() {
    let message = SocksMessage::Socks5PasswordAuthRequest {
        username: "testUsername".into(),
        password: Secret::new("testPassword".into()),
    };
    assert_eq!(
        decoded(ConnectionStatus::Socks5PasswordAuthRequest, &message),
        message
    );
}

#[test]
fn password_auth_response_decoder() {
    for status in [
        authentication::Status::Success,
        authentication::Status::Failure,
    ] {
        let message = SocksMessage::Socks5PasswordAuthResponse { status };
        assert_eq!(
            decoded(ConnectionStatus::Socks5PasswordAuthResponse, &message),
            message
        );
    }
}

#[test]
fn private_auth_request_decoder_keeps_the_remaining_bytes() {
    let bytes = [0x01, 0x04, 1, 2, 3, 4, b'G', b'E', b'T'];
    let (message, length) = decode(ConnectionStatus::Socks5PrivateAuthRequest, &bytes)
        .unwrap()
        .unwrap();
    assert_eq!(
        message,
        SocksMessage::Socks5PrivateAuthRequest {
            token: Secret::new(vec![1, 2, 3, 4])
        }
    );
    assert_eq!(&bytes[length..], b"GET");
}

#[test]
fn private_auth_request_decoder_fails_on_a_wrong_version() {
    assert!(
        decode(
            ConnectionStatus::Socks5PrivateAuthRequest,
            &[0x02, 0x03, b'a', b'b', b'c']
        )
        .is_err()
    );
}

// `DecoderError`
#[test]
fn decoder_errors() {
    let error = |status: ConnectionStatus, bytes: &[u8]| match decode(status, bytes) {
        Err(error) => error,
        _ => panic!("{bytes:?} did not fail"),
    };
    // A version that is not the one of the protocol
    assert!(matches!(
        error(ConnectionStatus::Socks5InitialRequest, b"\x04\x01\x00"),
        DecoderError::UnsupportedVersion { .. }
    ));
    assert!(matches!(
        error(
            ConnectionStatus::Socks5PasswordAuthRequest,
            b"\x02\x01a\x01b"
        ),
        DecoderError::UnsupportedVersion { .. }
    ));
    assert!(matches!(
        error(
            ConnectionStatus::Socks4CommandResponse,
            b"\x01\x5a\x00\x00\x00\x00\x00\x00"
        ),
        DecoderError::UnsupportedVersion { .. }
    ));
    // An unknown address type
    assert!(matches!(
        error(ConnectionStatus::Socks5CommandRequest, b"\x05\x01\x00\x09"),
        DecoderError::UnsupportedAddressType { .. }
    ));
    assert!(matches!(
        error(ConnectionStatus::Socks5CommandResponse, b"\x05\x00\x00\x09"),
        DecoderError::UnsupportedAddressType { .. }
    ));
    // A field that is too long
    let long_user_id = [&b"\x04\x01\x00\x50\x0a\x00\x00\x01"[..], &[b'a'; 256]].concat();
    assert!(matches!(
        error(ConnectionStatus::Socks4CommandRequest, &long_user_id),
        DecoderError::FieldTooLong { .. }
    ));
    // Invalid values: the port 0, an empty password, and text that is not UTF-8
    assert!(matches!(
        error(
            ConnectionStatus::Socks4CommandRequest,
            b"\x04\x01\x00\x00\x0a\x00\x00\x01\x00"
        ),
        DecoderError::InvalidValue { .. }
    ));
    assert!(matches!(
        error(
            ConnectionStatus::Socks5PasswordAuthRequest,
            b"\x01\x02\xff\xfe\x00"
        ),
        DecoderError::InvalidValue { .. }
    ));
    assert!(matches!(
        error(
            ConnectionStatus::Socks5CommandRequest,
            b"\x05\x01\x00\x03\x02\xff\xfe\x00\x50"
        ),
        DecoderError::InvalidValue { .. }
    ));
}

// The bytes of a response without an address, which is sent as an empty host name
#[test]
fn command_response_encoding_bytes() {
    let bytes = |address: SocksAddress, port: u16| {
        encoded(&socks5_response(
            Socks5ResponseStatus::Success,
            address,
            port,
        ))
        .unwrap()
        .to_vec()
    };
    // An address of the type of a host name, and none: version, success, RSV, type, length of the host, port
    assert_eq!(
        bytes(SocksAddress::Host(String::new()), 0),
        [0x05, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        bytes(SocksAddress::Host(String::new()), 80),
        [0x05, 0x00, 0x00, 0x03, 0x00, 0x00, 0x50]
    );
    assert_eq!(
        bytes(SocksAddress::Ipv4(Ipv4Addr::LOCALHOST), 80),
        [0x05, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x50]
    );
    // The same address back: a missing address is the zero address of its type
    assert_eq!(
        bytes(SocksAddress::Ipv4(Ipv4Addr::UNSPECIFIED), 0),
        [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
    );
    let mut ipv6 = vec![0x05, 0x00, 0x00, 0x04];
    ipv6.extend_from_slice(&[0; 16]);
    ipv6.extend_from_slice(&[0, 0]);
    assert_eq!(bytes(SocksAddress::Ipv6(Ipv6Addr::UNSPECIFIED), 0), ipv6);
}

// The port range
#[test]
fn command_request_port_range() {
    // A port is a `u16`, which has nothing above 65535. 0 and 65535 are written as they are
    for port in [0, 1, 65535] {
        let request = socks5_request(
            SocksCommandType::Bind,
            SocksAddress::Host("παράδειγμα.δοκιμήπαράδει".into()),
            port,
        );
        let (decoded, _) = decode(
            ConnectionStatus::Socks5CommandRequest,
            &encoded(&request).unwrap(),
        )
        .unwrap()
        .unwrap();
        assert!(
            matches!(decoded, SocksMessage::Socks5CommandRequest { port: decoded, .. } if decoded == port)
        );
    }
}

// A host name is converted to ASCII before its length counts
#[test]
fn idn_longer_than_255_chars() {
    let host = "παράδειγμα.δοκιμή".repeat(16);
    assert!(host.len() > 255);
    assert!(
        encoded(&socks5_request(
            SocksCommandType::Bind,
            SocksAddress::Host(host),
            1
        ))
        .is_err()
    );
    // A long host name that is short in ASCII is allowed
    let short = "παράδειγμα.δοκιμή".to_string();
    assert!(
        encoded(&socks5_request(
            SocksCommandType::Bind,
            SocksAddress::Host(short),
            1
        ))
        .is_ok()
    );
}

// The host name goes out as ASCII, and the port in network byte order
#[test]
fn idn_is_converted_for_a_host_request() {
    let request = socks5_request(
        SocksCommandType::Bind,
        SocksAddress::Host("bücher.example".into()),
        10000,
    );
    let mut expected = vec![0x05, 0x02, 0x00, 0x03, 21];
    expected.extend_from_slice(b"xn--bcher-kva.example");
    expected.extend_from_slice(&[0x27, 0x10]);
    assert_eq!(encoded(&request).unwrap().to_vec(), expected);
    let localhost = socks5_request(
        SocksCommandType::Bind,
        SocksAddress::Host("localhost".into()),
        10000,
    );
    assert_eq!(
        encoded(&localhost).unwrap().to_vec(),
        [
            &[0x05, 0x02, 0x00, 0x03, 9][..],
            b"localhost",
            &[0x27, 0x10]
        ]
        .concat()
    );
}

// The number of methods
#[test]
fn initial_request_methods() {
    // None is written, nor read
    let none = SocksMessage::Socks5InitialRequest {
        methods: Vec::new(),
    };
    assert!(encoded(&none).is_err());
    match decode(ConnectionStatus::Socks5InitialRequest, b"\x05\x00") {
        Err(error) => assert!(
            matches!(error, DecoderError::InvalidValue { .. }),
            "{error:?}"
        ),
        _ => panic!("no methods were read"),
    }
    // The number is unsigned: 128 and 255 are not read as negative
    for count in [1, 127, 128, 200, 255] {
        let mut bytes = vec![0x05, count as u8];
        bytes.extend(std::iter::repeat_n(0x00, count));
        let (message, length) = decode(ConnectionStatus::Socks5InitialRequest, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(length, bytes.len());
        assert_eq!(
            message,
            SocksMessage::Socks5InitialRequest {
                methods: vec![Authentication::Missing; count]
            }
        );
    }
    assert!(matches!(
        decode(ConnectionStatus::Socks5InitialRequest, b"\x05\x02\x00"),
        Ok(None)
    ));
}

// RFC 1929 allows any bytes, from 1 to 255 of them
#[test]
fn password_auth_request_bytes() {
    let request = |username: &[u8], password: &[u8]| SocksMessage::Socks5PasswordAuthRequest {
        username: username.to_vec(),
        password: Secret::new(password.to_vec()),
    };
    let any = request("παράδειγμα".as_bytes(), &[0x00, 0xff]);
    assert_eq!(
        decoded(ConnectionStatus::Socks5PasswordAuthRequest, &any),
        any
    );
    for (username, password, field) in [
        (&b""[..], &b"pw"[..], "username"),
        (&b"ada"[..], &b""[..], "password"),
    ] {
        let error = encoded(&request(username, password)).unwrap_err();
        assert_eq!(error.to_string(), format!("{field} may not be empty"));
    }
    assert!(matches!(
        decode(
            ConnectionStatus::Socks5PasswordAuthRequest,
            b"\x01\x00\x02pw"
        ),
        Err(DecoderError::InvalidValue { .. })
    ));
}

// Fields of 255 bytes: a length above 127 is not read as negative
#[test]
fn long_fields_decode() {
    let long = vec![b'a'; 255];
    let request = SocksMessage::Socks5PasswordAuthRequest {
        username: long.clone(),
        password: Secret::new(long.clone()),
    };
    assert_eq!(
        decoded(ConnectionStatus::Socks5PasswordAuthRequest, &request),
        request
    );
    let address = SocksAddress::Host("a".repeat(255));
    let request = socks5_request(SocksCommandType::Connect, address.clone(), 80);
    assert_eq!(
        decoded(ConnectionStatus::Socks5CommandRequest, &request),
        request
    );
    let response = socks5_response(Socks5ResponseStatus::Success, address, 80);
    assert_eq!(
        decoded(ConnectionStatus::Socks5CommandResponse, &response),
        response
    );
}

// RFC 1961: an abort has no length and no token
#[test]
fn gssapi_messages() {
    let message = |message_type, token: &[u8]| SocksMessage::Socks5GssapiMessage {
        message_type,
        token: token.to_vec(),
    };
    round_trip(
        ConnectionStatus::Socks5GssapiMessage,
        message(gssapi::MessageType::Authentication, b"token"),
        b"\x01\x01\x00\x05token",
    );
    round_trip(
        ConnectionStatus::Socks5GssapiMessage,
        message(gssapi::MessageType::Encapsulation, b""),
        b"\x01\x03\x00\x00",
    );
    round_trip(
        ConnectionStatus::Socks5GssapiMessage,
        message(gssapi::MessageType::Abort, b""),
        b"\x01\xff",
    );
    // Another version, an unknown type, and a token that does not fit the length
    assert!(matches!(
        decode(ConnectionStatus::Socks5GssapiMessage, b"\x05\x01\x00\x00"),
        Err(DecoderError::UnsupportedVersion { .. })
    ));
    assert!(matches!(
        decode(ConnectionStatus::Socks5GssapiMessage, b"\x01\x04\x00\x00"),
        Err(DecoderError::InvalidValue { .. })
    ));
    assert!(encoded(&message(gssapi::MessageType::Unknown(4), b"")).is_err());
    assert!(encoded(&message(gssapi::MessageType::Protection, &[0; 65536])).is_err());
}
