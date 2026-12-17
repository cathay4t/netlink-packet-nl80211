// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, Parseable};

use crate::{
    Ieee80211ActionFrame, Ieee80211ActionFrameBtmResponse,
    Ieee80211ActionFrameNeighborReportRequest, Ieee80211ActionFrameOther,
    Ieee80211AuthFrameSae, Ieee80211BtmRequest, Ieee80211BtmResponse,
    Ieee80211Frame, Ieee80211FrameTypeMgmt, Ieee80211MgmtHeader,
    Ieee80211NeighborReportRequest, Ieee80211NeighborReportResponse,
    Ieee80211StatusCode,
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
// A BSS Transition Management Query: WNM category 10, action 6, which has
// no typed variant. Its Action body is the Dialog Token 1 and the BSS
// Transition Query Reason 10.
#[test]
fn test_parse_unmodelled_action() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x01,
        0x0a, 0x06, 0x01, 0x0a,
    ];
    let frame = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::Other(other) = &frame else {
        panic!("unexpected variant: {frame:?}");
    };
    let mut header = action_header(AP, STA, AP);
    header.duration = 0x013a;
    header.seq_ctrl = 0x01a0;
    assert_eq!(other.header, header);
    assert_eq!(frame.header(), &header);
    assert_eq!(header.sta_mac(), STA);
    assert_eq!((other.category, other.action), (10, 6));
    assert_eq!(other.body(), [0x01, 0x0a]);
    assert_eq!(&Ieee80211ActionFrameOther::parse(&raw).unwrap(), other);
    assert_eq!(emit(&frame), raw);

    // The Category and Action fields alone make an Action frame.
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

/// A BTM Request whose Request Mode advertises subelements that the body
/// does not carry must yield no candidates instead of walking past the
/// body.
#[test]
fn parse_wnm_btm_request_without_advertised_subelements() {
    // Request Mode bit 3: the BSS Termination subelement (12 octets) is
    // announced but absent.
    let bss_termination = vec![7, 0x08, 0x00, 0x00, 0x14];
    let parsed =
        Ieee80211BtmRequest::parse(&bss_termination).expect("parse BTM");
    assert!(parsed.candidates.is_empty());

    // Request Mode bit 4: the ESS Disassociation Imminent subelement is
    // present, but its URL length runs past the body.
    let ess_disassoc = vec![7, 0x10, 0x00, 0x00, 0x14, 0xff];
    let parsed = Ieee80211BtmRequest::parse(&ess_disassoc).expect("parse BTM");
    assert!(parsed.candidates.is_empty());
}

#[test]
fn build_wnm_btm_response() {
    let sta = [0x02u8; 6];
    let ap = [0x01u8; 6];
    let target = [0x02, 0, 0, 0, 2, 0];
    let response = Ieee80211BtmResponse::new(
        7,
        Ieee80211BtmResponse::STATUS_ACCEPT,
        Some(target),
    );
    let expected_body = response.build();
    let frame: Ieee80211ActionFrame = Ieee80211ActionFrameBtmResponse::new(
        action_header(ap, sta, ap),
        response.clone(),
    )
    .into();
    let raw = emit(&frame);

    let parsed = Ieee80211ActionFrame::parse(&raw).expect("parse BTM response");
    let Ieee80211ActionFrame::BtmResponse(btm) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(btm.header, action_header(ap, sta, ap));
    assert_eq!(btm.body(), &expected_body[2..]);
    assert_eq!(btm.response, response);
}

#[test]
fn parse_rrm_neighbor_report_response() {
    let sta = [0x02u8; 6];
    let ap = [0x01u8; 6];
    let mut body = vec![0x2a];
    body.extend_from_slice(&[52, 13]); // Neighbor Report element
    body.extend_from_slice(&[0x02, 0, 0, 0, 3, 0]); // BSSID
    body.extend_from_slice(&[1, 0, 0, 0]); // BSSID info
    body.extend_from_slice(&[81, 6, 7]); // op class, channel, PHY
    body.extend_from_slice(&[6, 3, 1, 2, 3]); // optional subelement

    let frame: Ieee80211ActionFrame = Ieee80211ActionFrameOther::new(
        action_header(sta, ap, ap),
        Ieee80211NeighborReportResponse::CATEGORY,
        Ieee80211NeighborReportResponse::ACTION,
        body,
    )
    .into();
    let raw = emit(&frame);

    let parsed = Ieee80211ActionFrame::parse(&raw)
        .expect("parse neighbor report response");
    assert_eq!(parsed.header().sta_mac(), sta);
    let Ieee80211ActionFrame::NeighborReportResponse(response) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(response.response.dialog_token, 0x2a);
    assert_eq!(response.response.entries.len(), 1);
    let entry = &response.response.entries[0];
    assert_eq!(entry.bssid, [0x02, 0, 0, 0, 3, 0]);
    assert_eq!(entry.operating_class, 81);
    assert_eq!(entry.channel, 6);
    assert_eq!(entry.phy_type, 7);
}

#[test]
fn build_rrm_neighbor_report_request() {
    let sta = [0x02u8; 6];
    let ap = [0x01u8; 6];
    let request = Ieee80211NeighborReportRequest::new(0x2a);
    let frame: Ieee80211ActionFrame =
        Ieee80211ActionFrameNeighborReportRequest::new(
            action_header(ap, sta, ap),
            request.clone(),
        )
        .into();
    let raw = emit(&frame);

    let parsed = Ieee80211ActionFrame::parse(&raw)
        .expect("parse neighbor report request");
    let Ieee80211ActionFrame::NeighborReportRequest(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(frame.header, action_header(ap, sta, ap));
    assert_eq!(frame.body(), &[0x2a]);
    assert_eq!(frame.request, request);
}

#[test]
fn ieee80211_frame_dispatch() {
    let sta = [0x02u8; 6];
    let ap = [0x01u8; 6];

    let mut auth = Vec::new();
    Ieee80211AuthFrameSae::new(
        Ieee80211MgmtHeader::new(Ieee80211FrameTypeMgmt::Auth, ap, sta, ap),
        1,
        Ieee80211StatusCode::Success,
        vec![0; 16],
    )
    .emit(&mut auth)
    .unwrap();
    assert!(matches!(
        Ieee80211Frame::parse(&auth).expect("parse auth"),
        Ieee80211Frame::Auth(_)
    ));

    let action_frame: Ieee80211ActionFrame =
        Ieee80211ActionFrameNeighborReportRequest::new(
            action_header(ap, sta, ap),
            Ieee80211NeighborReportRequest::new(1),
        )
        .into();
    let action = emit(&action_frame);
    assert!(matches!(
        Ieee80211Frame::parse(&action).expect("parse action"),
        Ieee80211Frame::Action(_)
    ));

    // Probe Request subtype: no full-frame codec, kept as Other.
    assert!(matches!(
        Ieee80211Frame::parse(&[0x40, 0x00]).expect("parse other"),
        Ieee80211Frame::Other(_)
    ));
}
