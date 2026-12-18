// SPDX-License-Identifier: MIT

// On-wire `NL80211_ATTR_*` bytes captured on the `nl0` netlink monitor while a
// WPA3-Personal connection (hostapd + mac80211_hwsim, driven by
// wpa_supplicant) was torn down. The blobs are taken from the
// `NL80211_CMD_DEAUTHENTICATE` request/event and the `NL80211_CMD_DISCONNECT`
// event. Unless noted otherwise, each `raw` is a single netlink attribute
// (length, type, value), padded to the netlink 4-byte alignment, with the
// unrelated message/genl headers stripped. They validate our parsing and
// emitting against what the kernel and userspace exchange.

use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{Ieee80211ReasonCode, Nl80211Attr, Nl80211Command, Nl80211Message};

// NL80211_ATTR_REASON_CODE = 3 ("Deauthenticated because sending STA is
// leaving the BSS"). These exact bytes appear in both the
// CMD_DEAUTHENTICATE request and the CMD_DISCONNECT event.
#[test]
fn test_captured_reason_code() {
    let raw = vec![0x06, 0x00, 0x36, 0x00, 0x03, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::ReasonCode(Ieee80211ReasonCode::DeauthLeaving);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// The NL80211_CMD_DISCONNECT event the kernel sent to wpa_supplicant 2.12
// once hostapd 2.12 deauthenticated the station for its EAPOL-Logoff, with
// reason 23, IEEE 802.1X authentication failed. Captured on an `nlmon`
// interface on mac80211_hwsim radios of Linux 7.3.
#[test]
fn test_captured_disconnect_event() {
    let raw = vec![
        0x30, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x21, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x59, 0x00, 0x00, 0x00, 0x06, 0x00, 0x36, 0x00,
        0x17, 0x00, 0x00, 0x00, 0x04, 0x00, 0x47, 0x00,
    ];
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let message = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    assert_eq!(
        message,
        Nl80211Message {
            cmd: Nl80211Command::Disconnect,
            attributes: vec![
                Nl80211Attr::Wiphy(33),
                Nl80211Attr::IfIndex(89),
                Nl80211Attr::ReasonCode(Ieee80211ReasonCode::Ieee8021xFailed),
                Nl80211Attr::DisconnectedByAp,
            ],
        }
    );
    let mut buf = Vec::new();
    message.emit(&mut buf).unwrap();
    assert_eq!(buf, raw[4..]);
}

#[test]
fn test_captured_disconnected_by_ap() {
    // NL80211_ATTR_DISCONNECTED_BY_AP from a CMD_DISCONNECT event after
    // hostapd deauthenticated a station on mac80211_hwsim.
    let raw = vec![0x04, 0x00, 0x47, 0x00];
    let expected = Nl80211Attr::DisconnectedByAp;
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_MAC: the BSSID the STA deauthenticates from, taken from the
// CMD_DEAUTHENTICATE request (02:00:00:00:01:00).
#[test]
fn test_captured_deauthenticate_mac() {
    let raw = vec![
        0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_FRAME: the Deauthentication management frame delivered to
// userspace in the CMD_DEAUTHENTICATE event. Value length 26 bytes, so the
// attribute is padded to 32.
#[test]
fn test_captured_deauthenticate_frame() {
    let raw = vec![
        0x1e, 0x00, 0x33, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::Frame(vec![
        0xc0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x03, 0x00,
    ]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
