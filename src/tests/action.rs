// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, EncodeErrorKind, Parseable};

use crate::{
    Ieee80211ActionFrame, Ieee80211ActionFrameBtmQuery,
    Ieee80211ActionFrameNeighborReportRequest, Ieee80211ActionFrameOther,
    Ieee80211BtmQuery, Ieee80211BtmQueryReason, Ieee80211FrameTypeMgmt,
    Ieee80211MgmtHeader,
};

const AP: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
const STA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];

fn emit(frame: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    frame.emit(&mut buf).unwrap();
    buf
}

fn action_header(
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
) -> Ieee80211MgmtHeader {
    Ieee80211MgmtHeader::new(Ieee80211FrameTypeMgmt::Action, da, sa, bssid)
}

// Action frames of wpa_supplicant, captured on an `nlmon` interface while
// hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of
// Linux 7.3: the NL80211_ATTR_FRAME of the NL80211_CMD_FRAME events
// delivering them to hostapd.
//
// A BSS Transition Management Query: WNM category 10, action 6. Its
// Action body is the Dialog Token 1 and the BSS Transition Query Reason
// 10.
#[test]
fn test_parse_btm_query() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x01,
        0x0a, 0x06, 0x01, 0x0a,
    ];
    let frame = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::BtmQuery(btm) = &frame else {
        panic!("unexpected variant: {frame:?}");
    };
    let mut header = action_header(AP, STA, AP);
    header.duration = 0x013a;
    header.seq_ctrl = 0x01a0;
    assert_eq!(btm.header, header);
    assert_eq!(frame.header(), &header);
    assert_eq!(header.sta_mac(), Some(STA));
    assert_eq!((frame.category(), frame.action()), (10, 6));
    assert_eq!(
        btm.query,
        Ieee80211BtmQuery::new(
            1,
            Ieee80211BtmQueryReason::ReplayCounterFailures
        )
    );
    assert_eq!(emit(&frame), raw);
    let built =
        Ieee80211ActionFrameBtmQuery::new(btm.header, btm.query.clone());
    assert_eq!(emit(&built), raw);

    // An Action No Ack frame has the same body, but another subtype.
    let mut no_ack = btm.clone();
    no_ack.header.subtype = Ieee80211FrameTypeMgmt::ActionNoAck;
    let mut buf = Vec::new();
    let err = no_ack.emit(&mut buf).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
    assert!(buf.is_empty());

    // The Category and Action fields alone do not hold the fixed Query
    // fields, so they make an unmodelled Action frame.
    let frame = Ieee80211ActionFrame::parse(&raw[..26]).unwrap();
    let Ieee80211ActionFrame::Other(other) = &frame else {
        panic!("unexpected variant: {frame:?}");
    };
    assert!(other.body().is_empty());
    assert_eq!(emit(&frame), raw[..26]);
    assert!(Ieee80211ActionFrame::parse(&raw[..25]).is_err());
}

// A Neighbor Report Request with Dialog Token 1. Without its Dialog Token
// field, the frame is kept as an unmodelled Action frame.
#[test]
fn test_parse_malformed_action_body() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x01,
        0x05, 0x04, 0x01,
    ];
    let frame = Ieee80211ActionFrame::parse(&raw).unwrap();
    assert!(matches!(
        frame,
        Ieee80211ActionFrame::NeighborReportRequest(_)
    ));
    assert_eq!(emit(&frame), raw);

    let truncated = &raw[..26];
    assert!(
        Ieee80211ActionFrameNeighborReportRequest::parse(truncated).is_err()
    );
    let frame = Ieee80211ActionFrame::parse(truncated).unwrap();
    let Ieee80211ActionFrame::Other(other) = &frame else {
        panic!("unexpected variant: {frame:?}");
    };
    assert_eq!((other.category, other.action), (5, 4));
    assert!(other.body().is_empty());
    assert_eq!(emit(&frame), truncated);
}

// The Open System Authentication frame of hostapd tested in auth.rs.
#[test]
fn test_parse_action_rejects_authentication() {
    let raw = vec![
        0xb0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];
    assert!(Ieee80211ActionFrame::parse(&raw).is_err());
    assert!(Ieee80211ActionFrameOther::parse(&raw).is_err());
}
