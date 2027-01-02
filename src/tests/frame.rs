// SPDX-License-Identifier: MIT

// The NL80211_ATTR_FRAME of nl80211 events, captured on an `nlmon` interface
// while hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of
// Linux 7.3.

use netlink_packet_core::{Emitable, EncodeErrorKind, Parseable};

use crate::{
    Ieee80211ActionFrame, Ieee80211AssocRespFrame, Ieee80211AuthFrame,
    Ieee80211DisassocFrame, Ieee80211Frame, Ieee80211FrameControlFlags,
    Ieee80211FrameType, Ieee80211FrameTypeCtl, Ieee80211FrameTypeMgmt,
    Ieee80211MgmtHeader, Ieee80211ReasonCode,
};

const AP: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
const STA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];

fn emit(frame: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    frame.emit(&mut buf).unwrap();
    buf
}

// mac80211 strips HT Control. Extend just the header of an existing frame
// and verify that both the wire body and its typed interpretation survive.
fn check_ht_control(mut frame: Ieee80211Frame, original: &[u8]) {
    let header = match &mut frame {
        Ieee80211Frame::AssocResp(v) => &mut v.header,
        Ieee80211Frame::Auth(Ieee80211AuthFrame::OpenSystem(v)) => {
            &mut v.header
        }
        Ieee80211Frame::Action(
            Ieee80211ActionFrame::NeighborReportRequest(v),
        ) => &mut v.header,
        Ieee80211Frame::Deauth(v) => &mut v.header,
        Ieee80211Frame::Disassoc(v) => &mut v.header,
        Ieee80211Frame::Other(v) => &mut v.header,
        _ => panic!("unexpected frame"),
    };
    let control = [0x11, 0x22, 0x33, 0x44];
    header.flags |= Ieee80211FrameControlFlags::Htc;
    header.ht_control = Some(control);
    let bytes = emit(&frame);
    assert_eq!(bytes[1], original[1] | 0x80);
    assert_eq!(bytes[24..28], control);
    assert_eq!(bytes[28..], original[24..]);
    assert_eq!(Ieee80211Frame::parse(&bytes).unwrap(), frame);
}

#[test]
fn test_ht_control_requires_flag_and_complete_field() {
    let mut header =
        Ieee80211MgmtHeader::new(Ieee80211FrameTypeMgmt::Action, AP, STA, AP);
    let mut out = Vec::new();
    header.flags = Ieee80211FrameControlFlags::Htc;
    assert!(header.emit(&mut out).is_err());
    header.ht_control = Some([0; 4]);
    let bytes = emit(&header);
    assert_eq!(Ieee80211MgmtHeader::parse(&bytes).unwrap(), header);
    for len in 24..28 {
        assert!(Ieee80211MgmtHeader::parse(&bytes[..len]).is_err());
        assert!(Ieee80211Frame::parse(&bytes[..len]).is_err());
    }
    header.flags = Ieee80211FrameControlFlags::empty();
    assert!(header.emit(&mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn test_sta_mac_requires_an_individual_peer_of_the_bssid() {
    let header = |da, sa| {
        Ieee80211MgmtHeader::new(Ieee80211FrameTypeMgmt::Deauth, da, sa, AP)
    };
    assert_eq!(header(AP, STA).sta_mac(), Some(STA));
    assert_eq!(header(STA, AP).sta_mac(), Some(STA));
    assert_eq!(header([0xff; 6], AP).sta_mac(), None);
    assert_eq!(header([1, 0, 0, 0, 0, 1], AP).sta_mac(), None);
    assert_eq!(header(STA, [2; 6]).sta_mac(), None);
    assert_eq!(header(AP, AP).sta_mac(), None);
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

// The same Deauthentication frame, now parsed into its typed frame.
#[test]
fn test_parse_deauthentication_frame() {
    let raw = vec![
        0xc0, 0x40, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x00,
        0x03, 0x00,
    ];
    let frame = Ieee80211Frame::parse(&raw).unwrap();
    let Ieee80211Frame::Deauth(deauth) = &frame else {
        panic!("not a Deauthentication frame: {frame:?}");
    };
    assert_eq!(deauth.header, Ieee80211MgmtHeader::parse(&raw).unwrap());
    // Reason Code 3: deauthenticated because the STA is leaving.
    assert_eq!(deauth.reason_code, Ieee80211ReasonCode::DeauthLeaving);
    assert!(deauth.elements.is_empty());
    assert_eq!(frame.header(), &deauth.header);
    assert_eq!(
        frame.reason_code(),
        Some(Ieee80211ReasonCode::DeauthLeaving)
    );
    assert_eq!(emit(&frame), raw);
    check_ht_control(frame, &raw);

    // A body too short for its Reason Code field stays Other.
    let truncated = &raw[..25];
    let frame = Ieee80211Frame::parse(truncated).unwrap();
    assert!(matches!(frame, Ieee80211Frame::Other(_)));
    assert_eq!(emit(&frame), truncated);
    check_ht_control(frame, truncated);
}

// The Reason Code of a Disassociation frame is parsed from its body too.
#[test]
fn test_disassoc_reason_code() {
    let header =
        Ieee80211MgmtHeader::new(Ieee80211FrameTypeMgmt::Disassoc, AP, STA, AP);
    let frame = Ieee80211Frame::Disassoc(Ieee80211DisassocFrame::new(
        header,
        Ieee80211ReasonCode::PrevAuthNotValid,
    ));
    assert_eq!(
        frame.reason_code(),
        Some(Ieee80211ReasonCode::PrevAuthNotValid)
    );
    let mut buf = Vec::new();
    frame.emit(&mut buf).unwrap();
    assert_eq!(Ieee80211Frame::parse(&buf).unwrap(), frame);
    check_ht_control(frame, &buf);
}

// The Association Response tested in assoc.rs. Cut short of the end of its
// last element, it is kept as Other.
#[test]
fn test_parse_association_response_frame() {
    let raw = vec![
        0x10, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00,
        0x11, 0x04, 0x00, 0x00, 0x01, 0xc0, 0x01, 0x08, 0x82, 0x84, 0x8b, 0x96,
        0x0c, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x7f, 0x0b,
        0x04, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x10, 0x5a,
        0x03, 0x24, 0x01, 0x00,
    ];
    let frame = Ieee80211Frame::parse(&raw).unwrap();
    let assoc = Ieee80211AssocRespFrame::parse(&raw).unwrap();
    assert_eq!(frame.header(), &assoc.header);
    assert_eq!(frame, Ieee80211Frame::AssocResp(assoc));
    assert_eq!(emit(&frame), raw);
    check_ht_control(frame, &raw);

    let truncated = &raw[..63];
    let frame = Ieee80211Frame::parse(truncated).unwrap();
    let Ieee80211Frame::Other(other) = &frame else {
        panic!("not kept as Other: {frame:?}");
    };
    assert_eq!(other.header.subtype, Ieee80211FrameTypeMgmt::AssocResp);
    assert_eq!(other.body(), &raw[24..63]);
    assert_eq!(emit(&frame), truncated);
}

// The Open System Authentication frame of hostapd tested in auth.rs. Cut
// short of its Status Code field, it is kept as Other.
#[test]
fn test_parse_authentication_frame() {
    let raw = vec![
        0xb0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];
    let frame = Ieee80211Frame::parse(&raw).unwrap();
    let auth = Ieee80211AuthFrame::parse(&raw).unwrap();
    assert!(matches!(auth, Ieee80211AuthFrame::OpenSystem(_)));
    assert_eq!(frame.header(), auth.header());
    assert_eq!(frame.reason_code(), None);
    assert_eq!(frame, Ieee80211Frame::Auth(auth));
    assert_eq!(emit(&frame), raw);
    check_ht_control(frame, &raw);

    let truncated = &raw[..28];
    let frame = Ieee80211Frame::parse(truncated).unwrap();
    let Ieee80211Frame::Other(other) = &frame else {
        panic!("not kept as Other: {frame:?}");
    };
    assert_eq!(other.header.subtype, Ieee80211FrameTypeMgmt::Auth);
    assert_eq!(other.body(), &raw[24..28]);
    assert_eq!(emit(&frame), truncated);

    assert!(Ieee80211Frame::parse(&raw[..23]).is_err());
}

// The Neighbor Report Request of wpa_supplicant tested in action.rs.
#[test]
fn test_parse_action_frame() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x01,
        0x05, 0x04, 0x01,
    ];
    let frame = Ieee80211Frame::parse(&raw).unwrap();
    let action = Ieee80211ActionFrame::parse(&raw).unwrap();
    assert!(matches!(
        action,
        Ieee80211ActionFrame::NeighborReportRequest(_)
    ));
    assert_eq!(frame.header(), action.header());
    assert_eq!(frame, Ieee80211Frame::Action(action));
    assert_eq!(emit(&frame), raw);
    check_ht_control(frame, &raw);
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
    assert!(Ieee80211Frame::parse(&raw).is_err());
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
