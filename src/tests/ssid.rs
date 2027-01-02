// SPDX-License-Identifier: MIT

// IEEE 802.11 SSIDs contain 0..32 arbitrary octets. The parser must retain
// those octets verbatim while exposing a UTF-8 view only when one exists.

use netlink_packet_core::{
    DefaultNla, Emitable, Nla, Parseable, ParseableParametrized, NLA_F_NESTED,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    Ieee80211Element, Ieee80211Elements, Nl80211Attr, Nl80211Message,
    Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr, Nl80211Ssid,
};

const NL80211_CMD_GET_SCAN: u8 = 32;

// GBK encoded '无线', invalid UTF-8.
const NON_UTF8_SSID: [u8; 4] = [0xce, 0xde, 0xcf, 0xdf];

fn emit(attrs: &[Nl80211Attr]) -> Vec<u8> {
    let mut raw = Vec::new();
    for attr in attrs {
        attr.emit(&mut raw).unwrap();
    }
    raw
}

fn emit_elements(elements: &[Ieee80211Element]) -> Vec<u8> {
    let elements = Ieee80211Elements(elements.to_vec());
    let mut raw = Vec::new();
    elements.emit(&mut raw).unwrap();
    raw
}

fn parse(raw: &[u8]) -> Nl80211Message {
    Nl80211Message::parse_with_param(
        raw,
        GenlHeader {
            cmd: NL80211_CMD_GET_SCAN,
            version: 1,
        },
    )
    .unwrap()
}

#[test]
fn ssid_exposes_bytes_and_utf8_view() {
    let ssid = Nl80211Ssid::new(b"Test\0WIFI").unwrap();
    assert_eq!(b"Test\0WIFI", ssid.as_bytes());
    assert_eq!(Some("Test\0WIFI"), ssid.as_str());
}

#[test]
fn ssid_without_utf8_has_no_string_view() {
    let ssid = Nl80211Ssid::try_from(NON_UTF8_SSID.as_slice()).unwrap();
    assert_eq!(NON_UTF8_SSID, ssid.as_bytes());
    assert_eq!(None, ssid.as_str());
}

#[test]
fn ssid_limits_octets_not_characters() {
    assert_eq!(Nl80211Ssid::new([]).unwrap(), Nl80211Ssid::default());
    let mut binary = [0xff; 32];
    binary[0] = 0;
    assert_eq!(Nl80211Ssid::new(binary).unwrap().as_bytes(), binary);
    assert!(Nl80211Ssid::new([0; 33]).is_err());
    assert!(Nl80211Ssid::try_from(vec![0; 33]).is_err());
    let text = "\u{00e9}".repeat(17);
    assert!(text.parse::<Nl80211Ssid>().is_err());
    assert!(Nl80211Ssid::try_from(text.as_str()).is_err());
    assert!(Nl80211Ssid::try_from(text).is_err());
}

#[test]
fn oversized_ssids_preserve_the_enclosing_attribute_or_ie() {
    let oversized = vec![0xff; 33];
    let mut entries = Vec::new();
    DefaultNla::new(1, Vec::new()).emit(&mut entries).unwrap();
    DefaultNla::new(2, oversized.clone())
        .emit(&mut entries)
        .unwrap();
    let attrs = vec![
        Nl80211Attr::Other(DefaultNla::new(
            Nl80211Attr::Ssid(Nl80211Ssid::default()).kind(),
            oversized.clone(),
        )),
        Nl80211Attr::Other(DefaultNla::new(
            Nl80211Attr::ScanSsids(Vec::new()).kind(),
            entries,
        )),
        Nl80211Attr::SchedScanMatch(vec![Nl80211SchedScanMatch(vec![
            Nl80211SchedScanMatchAttr::Other(DefaultNla::new(
                Nl80211SchedScanMatchAttr::Ssid(Nl80211Ssid::default()).kind(),
                oversized.clone(),
            )),
        ])]),
        Nl80211Attr::Ssid(Nl80211Ssid::default()),
    ];
    let buf = emit(&attrs);
    let parsed = parse(&buf);
    assert_eq!(parsed.attributes, attrs);
    assert_eq!(emit(&parsed.attributes), buf);

    let ies = vec![
        Ieee80211Element::Other(0, oversized),
        Ieee80211Element::Ssid(Nl80211Ssid::default()),
    ];
    let buf = emit_elements(&ies);
    let parsed = Ieee80211Elements::parse(&buf).unwrap();
    assert_eq!(parsed.0, ies);
    assert_eq!(emit_elements(&parsed.0), buf);
}

#[test]
fn attr_ssid_roundtrips_as_one_attribute() {
    for ssid in [
        Nl80211Ssid::try_from("Test-WIFI").unwrap(),
        Nl80211Ssid::new(b"Test\0WIFI").unwrap(),
        Nl80211Ssid::new(NON_UTF8_SSID).unwrap(),
    ] {
        let raw = emit(&[Nl80211Attr::Ssid(ssid.clone())]);
        assert_eq!(parse(&raw).attributes, vec![Nl80211Attr::Ssid(ssid)]);
    }
}

#[test]
fn scan_ssids_roundtrip_without_derived_attributes() {
    let ssids = vec![
        Nl80211Ssid::new("Test-WIFI").unwrap(),
        Nl80211Ssid::default(),
        Nl80211Ssid::new(NON_UTF8_SSID).unwrap(),
    ];
    let raw = emit(&[Nl80211Attr::ScanSsids(ssids.clone())]);
    assert_eq!(parse(&raw).attributes, vec![Nl80211Attr::ScanSsids(ssids)]);
}

#[test]
fn scan_ssids_flags_kind_as_nested() {
    let attr =
        Nl80211Attr::ScanSsids(vec![Nl80211Ssid::new("Test-WIFI").unwrap()]);
    assert_eq!(attr.kind(), 45 | NLA_F_NESTED);
    assert_eq!(attr.kind_bare(), 45);
    assert!(attr.is_nested());
}

#[test]
fn information_element_ssid_roundtrips_without_derived_elements() {
    for ssid in [
        Nl80211Ssid::new("Test-WIFI").unwrap(),
        Nl80211Ssid::new(NON_UTF8_SSID).unwrap(),
    ] {
        let elements = vec![Ieee80211Element::Ssid(ssid)];
        let raw = emit_elements(&elements);
        assert_eq!(Ieee80211Elements::parse(&raw).unwrap().0, elements);
    }
}

#[test]
fn sched_scan_match_ssid_roundtrips_without_derived_attributes() {
    let attrs = vec![Nl80211Attr::SchedScanMatch(vec![Nl80211SchedScanMatch(
        vec![Nl80211SchedScanMatchAttr::Ssid(
            Nl80211Ssid::new(NON_UTF8_SSID).unwrap(),
        )],
    )])];
    let raw = emit(&attrs);
    assert_eq!(parse(&raw).attributes, attrs);
}
