// SPDX-License-Identifier: MIT

// On-wire `NL80211_ATTR_*` bytes captured on the `nl0` netlink monitor while
// associating to a WPA3-Personal AP (hostapd + mac80211_hwsim) driven by
// wpa_supplicant. Each `raw` blob is a single netlink attribute (length, type,
// value), padded to the netlink 4-byte alignment, taken from the
// `NL80211_CMD_AUTHENTICATE` / `NL80211_CMD_ASSOCIATE` messages. They validate
// our parsing and emitting against what the kernel and userspace exchange.
//
// One full `NL80211_CMD_CONNECT` message was captured from a FullMAC device.
// Environment-specific interface, BSSID, and SSID values are normalized.
// The failed `NL80211_CMD_CONNECT` events are full messages as well.

use netlink_packet_core::{
    Emitable, EthernetProtocol, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211Element,
    Ieee80211ElementRsn, Ieee80211ElementSupportedOperatingClasses,
    Ieee80211Elements, Ieee80211ExtendedCapability, Ieee80211OperatingClass,
    Ieee80211RsnCapabilities, Ieee80211StatusCode, Nl80211Attr,
    Nl80211AuthType, Nl80211Command, Nl80211Message, Nl80211Ssid,
    Nl80211TimeoutReason, Nl80211UseMfp, Nl80211WpaVersions,
};

// NL80211_ATTR_AUTH_TYPE = NL80211_AUTHTYPE_SAE (from CMD_AUTHENTICATE).
#[test]
fn test_captured_auth_type_sae() {
    let raw = vec![0x08, 0x00, 0x35, 0x00, 0x04, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::AuthType(Nl80211AuthType::Sae);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_WPA_VERSIONS = NL80211_WPA_VERSION_3.
#[test]
fn test_captured_wpa_versions() {
    let raw = vec![0x08, 0x00, 0x4b, 0x00, 0x04, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa3);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_CIPHER_SUITES_PAIRWISE = 00-0f-ac:4 (CCMP-128).
#[test]
fn test_captured_ciphers_pairwise() {
    let raw = vec![0x08, 0x00, 0x49, 0x00, 0x04, 0xac, 0x0f, 0x00];
    let expected =
        Nl80211Attr::CipherSuitesPairwise(vec![Ieee80211CipherSuite::Ccmp128]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_CIPHER_SUITE_GROUP = 00-0f-ac:4 (CCMP-128).
#[test]
fn test_captured_cipher_group() {
    let raw = vec![0x08, 0x00, 0x4a, 0x00, 0x04, 0xac, 0x0f, 0x00];
    let expected = Nl80211Attr::CipherSuiteGroup(Ieee80211CipherSuite::Ccmp128);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_AKM_SUITES = 00-0f-ac:8 (SAE).
#[test]
fn test_captured_akm_suites() {
    let raw = vec![0x08, 0x00, 0x4c, 0x00, 0x08, 0xac, 0x0f, 0x00];
    let expected = Nl80211Attr::AkmSuites(vec![Ieee80211AkmSuite::Sae]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_USE_MFP = NL80211_MFP_REQUIRED.
#[test]
fn test_captured_use_mfp() {
    let raw = vec![0x08, 0x00, 0x42, 0x00, 0x01, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::UseMfp(Nl80211UseMfp::Required);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_SOCKET_OWNER (flag).
#[test]
fn test_captured_socket_owner() {
    let raw = vec![0x04, 0x00, 0xcc, 0x00];
    let expected = Nl80211Attr::SocketOwner;
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_CONTROL_PORT_OVER_NL80211 (flag) from the association request.
#[test]
fn test_captured_control_port_over_nl80211() {
    let raw = vec![0x04, 0x00, 0x08, 0x01];
    let expected = Nl80211Attr::ControlPortOverNl80211;
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_local_mac_policy_status_code() {
    let status = Ieee80211StatusCode::DeniedLocalMacAddressPolicyViolation;
    assert_eq!(Ieee80211StatusCode::from(125), status);
    assert_eq!(u16::from(status), 125);
    let name = "denied_local_mac_address_policy_violation";
    assert_eq!(status.to_string(), name);
    for input in [name, "denied_local_mac_address_not_supported"] {
        assert_eq!(input.parse::<Ieee80211StatusCode>().unwrap(), status);
    }
}

// NL80211_ATTR_STATUS_CODE = 0 (success) from the CMD_CONNECT event.
#[test]
fn test_captured_status_code() {
    let raw = vec![0x06, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::StatusCode(Ieee80211StatusCode::Success);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// The NL80211_CMD_CONNECT events the kernel sent to `iw` 6.17 for failed
// `iw connect` requests, captured on an `nlmon` interface on
// mac80211_hwsim radios of Linux 7.3.
fn parse_connect_event(raw: &[u8]) -> Nl80211Message {
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let message = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    let mut buf = Vec::new();
    message.emit(&mut buf).unwrap();
    assert_eq!(buf, raw[4..]);
    message
}

// The AP was gone, so authenticating to its cached BSS timed out.
#[test]
fn test_captured_connect_auth_timeout_event() {
    let raw = vec![
        0x2e, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x31, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x48, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x41, 0x00, 0x08, 0x00, 0xf8, 0x00,
        0x02, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        parse_connect_event(&raw),
        Nl80211Message {
            cmd: Nl80211Command::Connect,
            attributes: vec![
                Nl80211Attr::Wiphy(8),
                Nl80211Attr::IfIndex(49),
                Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x00]),
                Nl80211Attr::StatusCode(
                    Ieee80211StatusCode::UnspecifiedFailure
                ),
                Nl80211Attr::TimedOut,
                Nl80211Attr::TimeoutReason(Nl80211TimeoutReason::Auth),
            ],
        }
    );
}

// No AP used the SSID, so the kernel found no BSS to connect to and gave
// no reason.
#[test]
fn test_captured_connect_no_bss_event() {
    let raw = vec![
        0x2e, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x31, 0x00, 0x00, 0x00, 0x06, 0x00, 0x48, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x41, 0x00, 0x08, 0x00, 0xf8, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        parse_connect_event(&raw),
        Nl80211Message {
            cmd: Nl80211Command::Connect,
            attributes: vec![
                Nl80211Attr::Wiphy(8),
                Nl80211Attr::IfIndex(49),
                Nl80211Attr::StatusCode(
                    Ieee80211StatusCode::UnspecifiedFailure
                ),
                Nl80211Attr::TimedOut,
                Nl80211Attr::TimeoutReason(Nl80211TimeoutReason::Unspecified),
            ],
        }
    );
}

// NL80211_ATTR_REQ_IE (77) from the successful CMD_CONNECT event captured
// in `tests/event.rs` (`test_captured_connect_result_event`): the
// (re)association request IEs as sent out by the card (SSID, rates, RSN,
// extended capabilities).
#[test]
fn test_captured_req_ie() {
    let raw = vec![
        0x60, 0x00, 0x4d, 0x00, 0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57,
        0x49, 0x46, 0x49, 0x01, 0x08, 0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18,
        0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x30, 0x1a, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x08, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 0x06, 0x7f,
        0x0a, 0x04, 0x00, 0x4a, 0x02, 0x01, 0x40, 0x00, 0x40, 0x00, 0x01, 0x3b,
        0x17, 0x51, 0x51, 0x52, 0x53, 0x54, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
        0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x00, 0x82, 0x80,
    ];
    let expected = Nl80211Attr::ReqIe(raw[4..].to_vec());
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_RESP_IE (78) from the same captured CMD_CONNECT event: the
// (re)association response IEs as sent by the peer (rates, extended
// capabilities). The attribute is followed by two bytes of netlink padding.
#[test]
fn test_captured_resp_ie() {
    let raw = vec![
        0x1e, 0x00, 0x4e, 0x00, 0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12,
        0x18, 0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x7f, 0x08, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::RespIe(raw[4..30].to_vec());
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_IE value from the association request: the RSN information
// element (plus extended capabilities and supported operating classes) that
// wpa_supplicant inserts. Parsed with `Ieee80211Elements::parse()`.
#[test]
fn test_captured_ie_rsn() {
    let raw = vec![
        0x30, 0x1a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, 0xc0, 0x00, 0x00, 0x00,
        0x00, 0x0f, 0xac, 0x06, 0x7f, 0x0a, 0x04, 0x00, 0x4a, 0x02, 0x01, 0x40,
        0x00, 0x40, 0x00, 0x01, 0x3b, 0x17, 0x51, 0x51, 0x52, 0x53, 0x54, 0x73,
        0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
        0x80, 0x81, 0x00, 0x82, 0x80,
    ];
    let expected = Ieee80211Elements(vec![
        Ieee80211Element::Rsn(Ieee80211ElementRsn {
            version: 1,
            group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
            pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128],
            akm_suites: vec![Ieee80211AkmSuite::Sae],
            rsn_capabilities: Some(
                Ieee80211RsnCapabilities::Mfpr | Ieee80211RsnCapabilities::Mfpc,
            ),
            pmkids: vec![],
            group_mgmt_cipher: Some(Ieee80211CipherSuite::BipCmac128),
        }),
        Ieee80211Element::ExtendedCapability(Ieee80211ExtendedCapability(
            vec![4, 0, 74, 2, 1, 64, 0, 64, 0, 1],
        )),
        Ieee80211Element::SupportedOperatingClasses(
            Ieee80211ElementSupportedOperatingClasses {
                current_operating_class: Ieee80211OperatingClass::Global2_4GHz(
                    81,
                ),
                operating_classes: [
                    81, 82, 83, 84, 115, 116, 117, 118, 119, 120, 121, 122,
                    123, 124, 125, 126, 127, 128, 129,
                ]
                .map(Ieee80211OperatingClass::from)
                .to_vec(),
                current_operating_class_extension: None,
                operating_class_duples: Some(vec![[
                    Ieee80211OperatingClass::Global5GHz(130),
                    Ieee80211OperatingClass::Global5GHz(128),
                ]]),
            },
        ),
    ]);
    assert_eq!(expected, Ieee80211Elements::parse(&raw).unwrap());
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_FRAME: the (re)association response management frame
// delivered to userspace in the CMD_ASSOCIATE event.
#[test]
fn test_captured_frame() {
    let raw = vec![
        0x3c, 0x00, 0x33, 0x00, 0x10, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0xb0, 0x01, 0x11, 0x04, 0x00, 0x00, 0x01, 0xc0, 0x01, 0x08,
        0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48,
        0x60, 0x6c, 0x7f, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
    ];
    let expected = Nl80211Attr::Frame(vec![
        0x10, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0xb0, 0x01,
        0x11, 0x04, 0x00, 0x00, 0x01, 0xc0, 0x01, 0x08, 0x82, 0x84, 0x8b, 0x96,
        0x0c, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x7f, 0x08,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
    ]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// Captured FullMAC `NL80211_CMD_CONNECT` request with environment-specific
// values normalized. Selector 00-0f-ac:24 is called SAE-EXT-KEY by
// wpa_supplicant; this crate currently names it `SaeGroupDependentHash`.
#[test]
fn test_captured_fullmac_connect_sae_ext_key_request() {
    let raw = vec![
        0x2e, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x04, 0x00, 0xcc, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0xc8, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x26, 0x00, 0x6c, 0x09, 0x00, 0x00,
        0x08, 0x00, 0xc9, 0x00, 0x6c, 0x09, 0x00, 0x00, 0x13, 0x00, 0x34, 0x00,
        0x66, 0x75, 0x6c, 0x6c, 0x6d, 0x61, 0x63, 0x2d, 0x74, 0x65, 0x73, 0x74,
        0x2d, 0x30, 0x31, 0x00, 0x2e, 0x00, 0x2a, 0x00, 0x30, 0x1a, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x18, 0xcc, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 0x06,
        0x7f, 0x04, 0x00, 0x00, 0x0a, 0x02, 0x3b, 0x03, 0x51, 0x51, 0x52, 0xf4,
        0x01, 0x20, 0x00, 0x00, 0x08, 0x00, 0x4b, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x49, 0x00, 0x04, 0xac, 0x0f, 0x00, 0x08, 0x00, 0x4a, 0x00,
        0x04, 0xac, 0x0f, 0x00, 0x08, 0x00, 0x4c, 0x00, 0x18, 0xac, 0x0f, 0x00,
        0x04, 0x00, 0x44, 0x00, 0x06, 0x00, 0x66, 0x00, 0x8e, 0x88, 0x00, 0x00,
        0x04, 0x00, 0x05, 0x01, 0x04, 0x00, 0x3b, 0x01, 0x08, 0x00, 0x42, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x2a, 0x01, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x35, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x46, 0x00,
        0x04, 0x00, 0xcc, 0x00,
    ];
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let message = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();

    assert_eq!(Nl80211Command::Connect, message.cmd);
    assert_eq!(21, message.attributes.len());
    assert!(message.attributes.contains(&Nl80211Attr::IfIndex(2)));
    assert!(message
        .attributes
        .contains(&Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00,])));
    assert!(message.attributes.contains(&Nl80211Attr::WiphyFreq(2412)));
    assert!(message.attributes.contains(&Nl80211Attr::Ssid(
        Nl80211Ssid::new("fullmac-test-01").unwrap()
    )));
    assert!(message
        .attributes
        .contains(&Nl80211Attr::AuthType(Nl80211AuthType::Sae)));
    assert!(message
        .attributes
        .contains(&Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa3)));
    assert!(message
        .attributes
        .contains(&Nl80211Attr::CipherSuitesPairwise(vec![
            Ieee80211CipherSuite::Ccmp128
        ],)));
    assert!(message.attributes.contains(&Nl80211Attr::CipherSuiteGroup(
        Ieee80211CipherSuite::Ccmp128,
    )));
    assert!(message.attributes.contains(&Nl80211Attr::AkmSuites(vec![
        Ieee80211AkmSuite::SaeGroupDependentHash,
    ])));
    assert!(message
        .attributes
        .contains(&Nl80211Attr::UseMfp(Nl80211UseMfp::Required,)));
    assert!(message.attributes.contains(&Nl80211Attr::Privacy));
    assert!(message.attributes.contains(&Nl80211Attr::ControlPort));
    assert!(message
        .attributes
        .contains(&Nl80211Attr::ControlPortEthertype(EthernetProtocol::Pae)));
    assert!(message
        .attributes
        .contains(&Nl80211Attr::ExternalAuthSupport));
    assert!(message.attributes.contains(&Nl80211Attr::MloSupport));
    assert!(message.attributes.contains(&Nl80211Attr::SocketOwner));
    let mut buf = Vec::new();
    message.emit(&mut buf).unwrap();
    assert_eq!(buf, raw[4..]);
}

// NL80211_AUTHTYPE_EPPKE (8) and NL80211_AUTHTYPE_IEEE8021X (9): modelled
// explicitly now that AUTHENTICATE supports both with AUTH_DATA.
#[test]
fn test_auth_types_eppke_and_ieee8021x() {
    for (value, expected) in [
        (8u32, Nl80211AuthType::Eppke),
        (9u32, Nl80211AuthType::Ieee8021x),
    ] {
        assert_eq!(Nl80211AuthType::from(value), expected);
        assert_eq!(u32::from(expected), value);
        let attr = Nl80211Attr::AuthType(expected);
        let mut buf = Vec::new();
        attr.emit(&mut buf).unwrap();
        assert_eq!(
            buf,
            [0x08, 0x00, 0x35, 0x00, value as u8, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            Nl80211Attr::parse(&NlaBuffer::new(&buf).unwrap()).unwrap(),
            attr
        );
    }
}
