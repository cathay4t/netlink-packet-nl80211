// SPDX-License-Identifier: MIT

// Round-trip tests for the roaming-related attributes
// (`NL80211_ATTR_PREV_BSSID`, `NL80211_ATTR_PMKID`, `NL80211_ATTR_PMK`,
// `NL80211_ATTR_PMK_LIFETIME`, `NL80211_ATTR_PMK_REAUTH_THRESHOLD`). The PMKSA
// attributes come from the `NL80211_CMD_SET_PMKSA` and `NL80211_CMD_DEL_PMKSA`
// requests wpa_supplicant 2.12 sent, captured on an `nlmon` interface on
// mac80211_hwsim radios of Linux 7.3. The other raw blobs are hand-built
// netlink attributes (length, type, value) padded to the 4-byte netlink
// alignment, mirroring the kernel's `nla_put` wire format.

use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{Ieee80211Pmkid, Nl80211Attr, Nl80211Command, Nl80211Message};

const PMKID: Ieee80211Pmkid = Ieee80211Pmkid([
    0x66, 0x6b, 0xa9, 0x84, 0xcf, 0x9c, 0x64, 0x03, 0x3c, 0x97, 0x6d, 0x70,
    0x63, 0xad, 0x5d, 0xe7,
]);
const AP_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];

fn assert_roundtrip(expected: Nl80211Attr, raw: Vec<u8>) {
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

fn parse_message(raw: &[u8]) -> Nl80211Message {
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let message = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    let mut buf = Vec::new();
    message.emit(&mut buf).unwrap();
    assert_eq!(buf, raw[4..]);
    message
}

// wpa_supplicant authenticated to the AP with SAE-EXT-KEY on group 20 and
// cached the PMKSA in the driver, along with the 48-octet PMK.
#[test]
fn test_captured_set_pmksa_request() {
    let raw = vec![
        0x34, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x5f, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x55, 0x00, 0x66, 0x6b, 0xa9, 0x84, 0xcf, 0x9c, 0x64, 0x03,
        0x3c, 0x97, 0x6d, 0x70, 0x63, 0xad, 0x5d, 0xe7, 0x0a, 0x00, 0x06, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1f, 0x01,
        0xc0, 0xa8, 0x00, 0x00, 0x05, 0x00, 0x20, 0x01, 0x46, 0x00, 0x00, 0x00,
        0x34, 0x00, 0xfe, 0x00, 0xc7, 0x1f, 0x64, 0x77, 0x14, 0x02, 0xee, 0xbc,
        0xea, 0xdf, 0x95, 0x9f, 0xb6, 0x61, 0xec, 0xf0, 0x6d, 0xc5, 0xea, 0x46,
        0x61, 0x2f, 0xd2, 0xdb, 0x00, 0xd4, 0x18, 0xaa, 0xea, 0x64, 0xd9, 0x5e,
        0xd2, 0xce, 0xa2, 0x67, 0x13, 0x22, 0x8f, 0x13, 0x40, 0x10, 0xa2, 0xbc,
        0xb7, 0x11, 0x19, 0x7a,
    ];
    assert_eq!(
        parse_message(&raw),
        Nl80211Message {
            cmd: Nl80211Command::SetPmksa,
            attributes: vec![
                Nl80211Attr::IfIndex(95),
                Nl80211Attr::Pmkid(PMKID),
                Nl80211Attr::Mac(AP_MAC),
                Nl80211Attr::PmkLifetime(43200),
                Nl80211Attr::PmkReauthThreshold(70),
                Nl80211Attr::Pmk(raw[64..].to_vec()),
            ],
        }
    );
}

// wpa_supplicant removed the same PMKSA from the driver as it shut down.
#[test]
fn test_captured_del_pmksa_request() {
    let raw = vec![
        0x35, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x5f, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x55, 0x00, 0x66, 0x6b, 0xa9, 0x84, 0xcf, 0x9c, 0x64, 0x03,
        0x3c, 0x97, 0x6d, 0x70, 0x63, 0xad, 0x5d, 0xe7, 0x0a, 0x00, 0x06, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        parse_message(&raw),
        Nl80211Message {
            cmd: Nl80211Command::DelPmksa,
            attributes: vec![
                Nl80211Attr::IfIndex(95),
                Nl80211Attr::Pmkid(PMKID),
                Nl80211Attr::Mac(AP_MAC),
            ],
        }
    );
}

// NL80211_ATTR_PREV_BSSID (79): the BSSID of the current AP, turning
// NL80211_CMD_ASSOCIATE into a reassociation.
#[test]
fn test_prev_bssid_roundtrip() {
    let raw = vec![
        0x0a, 0x00, 0x4f, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    assert_roundtrip(
        Nl80211Attr::PrevBssid([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
        raw,
    );
}

// NL80211_ATTR_PREV_BSSID with an invalid length must be rejected.
#[test]
fn test_prev_bssid_invalid_len() {
    let raw = vec![0x08, 0x00, 0x4f, 0x00, 0x02, 0x00, 0x00, 0x00];
    assert!(Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).is_err());
}

// A PMKID of any length other than WLAN_PMKID_LEN (16) must be rejected.
#[test]
fn test_pmkid_invalid_len() {
    let mut raw = vec![0x0c, 0x00, 0x55, 0x00];
    raw.extend_from_slice(&[0x42; 8]);
    assert!(Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).is_err());
}
