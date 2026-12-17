// SPDX-License-Identifier: MIT

// The NL80211_ATTR_FRAME of nl80211 events, captured on an `nlmon` interface
// while hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of
// Linux 7.3.

use netlink_packet_core::{Emitable, EncodeErrorKind, Parseable};

use crate::{
    Ieee80211FrameControlFlags, Ieee80211FrameType, Ieee80211FrameTypeCtl,
    Ieee80211FrameTypeMgmt, Ieee80211MgmtHeader,
};

const AP: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
const STA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];

fn emit(frame: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    frame.emit(&mut buf).unwrap();
    buf
}

// An NL80211_CMD_FRAME event delivering to hostapd the Deauthentication
// frame, reason 3, of a STA using management frame protection: mac80211
// decrypted it, but left the Protected Frame subfield set.
#[test]
fn test_parse_protected_mgmt_header() {
    let raw = vec![
        0xc0, 0x40, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x00,
        0x03, 0x00,
    ];
    let header = Ieee80211MgmtHeader::parse(&raw).unwrap();
    let mut expected =
        Ieee80211MgmtHeader::new(Ieee80211FrameTypeMgmt::Deauth, AP, STA, AP);
    expected.flags = Ieee80211FrameControlFlags::ProtectedFrame;
    expected.duration = 0x013a;
    expected.seq_ctrl = 0x00f0;
    assert_eq!(header, expected);
    assert_eq!(emit(&header), raw[..24]);
}

// An NL80211_CMD_CONTROL_PORT_FRAME event carries no 802.11 frame in its
// NL80211_ATTR_FRAME but an EAPOL frame: the first 24 octets of EAPOL-Key
// message 1 of the 4-way handshake delivered to wpa_supplicant.
#[test]
fn test_parse_mgmt_header_rejects_eapol() {
    let raw = vec![
        0x02, 0x03, 0x00, 0x5f, 0x02, 0x00, 0x8a, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x35, 0x88, 0x74, 0xfb, 0x79, 0x35, 0xe4,
    ];
    assert!(Ieee80211MgmtHeader::parse(&raw).is_err());
}

// The Type and Subtype of a Control frame have no place in the Frame
// Control field of a management frame.
#[test]
fn test_emit_mgmt_header_rejects_control_subtype() {
    let ack = Ieee80211FrameType::Control(Ieee80211FrameTypeCtl::Ack);
    let mut header =
        Ieee80211MgmtHeader::new(Ieee80211FrameTypeMgmt::Action, AP, STA, AP);
    header.subtype = Ieee80211FrameTypeMgmt::Other(u16::from(ack));
    let mut buf = Vec::new();
    let err = header.emit(&mut buf).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
    assert!(buf.is_empty());
}
