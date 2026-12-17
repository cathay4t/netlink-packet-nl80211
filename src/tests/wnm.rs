// SPDX-License-Identifier: MIT

use crate::{Ieee80211ActionFrame, Ieee80211BtmRequest, Ieee80211BtmResponse};

// A BSS Transition Management Request with a preferred candidate list,
// captured on an `nlmon` interface while hostapd 2.12 and wpa_supplicant
// 2.12 ran on mac80211_hwsim radios of Linux 7.3: the NL80211_ATTR_FRAME of
// the NL80211_CMD_FRAME event delivering it to the station. Each Neighbor
// Report element ends with a BSS Transition Candidate Preference
// subelement, 255 for the first candidate and 128 for the second.
#[test]
fn test_parse_btm_request_candidates() {
    let raw = vec![
        0xd0, 0x00, 0x3c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00,
        0x0a, 0x07, 0x05, 0x03, 0x00, 0x00, 0xff, 0x34, 0x10, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x73, 0x24, 0x09, 0x03, 0x01,
        0xff, 0x34, 0x10, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x8f, 0x08, 0x00,
        0x00, 0x73, 0x24, 0x09, 0x03, 0x01, 0x80,
    ];
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::BtmRequest(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    let req = &frame.request;
    assert_eq!(req.dialog_token, 5);
    assert!(req.preferred_candidates);
    assert_eq!(req.disassoc_timer, 0);
    assert_eq!(req.validity_interval, 255);
    let candidates: Vec<_> = req
        .candidates
        .iter()
        .map(|c| {
            (
                c.bssid,
                c.bssid_info,
                c.operating_class,
                c.channel,
                c.phy_type,
                c.preference,
            )
        })
        .collect();
    assert_eq!(
        candidates,
        vec![
            ([0x02, 0, 0, 0, 0, 0], 0, 115, 36, 9, Some(255)),
            ([0x02, 0, 0, 0, 0x03, 0], 0x088f, 115, 36, 9, Some(128)),
        ]
    );
    assert_eq!(parsed.to_bytes(), raw);
}

#[test]
fn test_parse_btm_request_no_candidates() {
    let body = vec![
        3, 0x06, // disassoc imminent + BSS termination flags
        0x0a, 0x00, // disassociation timer = 10
        0x05, // validity interval
    ];
    let req = Ieee80211BtmRequest::parse(&body).expect("parse");
    assert_eq!(req.dialog_token, 3);
    assert!(!req.preferred_candidates);
    assert_eq!(req.disassoc_timer, 10);
    assert!(req.candidates.is_empty());
}

#[test]
fn test_parse_btm_request_too_short() {
    assert!(Ieee80211BtmRequest::parse(&[1, 0]).is_none());
}

#[test]
fn test_build_btm_response() {
    let target = [0x02, 0x00, 0x00, 0x00, 0x02, 0x00];
    let frame = Ieee80211BtmResponse::new(
        7,
        Ieee80211BtmResponse::STATUS_ACCEPT,
        target,
    )
    .build();
    assert_eq!(frame[0], Ieee80211BtmResponse::CATEGORY);
    assert_eq!(frame[1], Ieee80211BtmResponse::ACTION);
    assert_eq!(frame[2], 7); // dialog token echoed
    assert_eq!(frame[3], Ieee80211BtmResponse::STATUS_ACCEPT);
    assert_eq!(frame[4], 0); // termination delay
    assert_eq!(&frame[5..11], target.as_slice());
}

#[test]
fn test_btm_action_numbers() {
    // Sanity: the action codes used on the wire (802.11-2020 Table
    // 9-459): 6 is the BTM Query, 7 the Request, 8 the Response.
    assert_eq!(Ieee80211BtmRequest::ACTION, 7);
    assert_eq!(Ieee80211BtmResponse::ACTION, 8);
    assert_eq!(Ieee80211BtmRequest::CATEGORY, 10);
}
