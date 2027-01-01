// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, EncodeErrorKind, Parseable};

use crate::{
    Ieee80211ActionFrame, Ieee80211ActionFrameBtmRequest,
    Ieee80211ActionFrameBtmResponse, Ieee80211BssTerminationDuration,
    Ieee80211BtmRequest, Ieee80211BtmRequestMode, Ieee80211BtmResponse,
    Ieee80211BtmStatusCode, Ieee80211OperatingClass,
};

const AP: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];

fn emit(frame: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    frame.emit(&mut buf).unwrap();
    buf
}

fn emit_err(frame: &impl Emitable) -> EncodeErrorKind {
    let mut buf = Vec::new();
    let err = frame.emit(&mut buf).unwrap_err();
    assert!(buf.is_empty());
    err.kind
}

// A BSS Transition Management Request with a preferred candidate list,
// captured on an `nlmon` interface while hostapd 2.12 and wpa_supplicant
// 2.12 ran on mac80211_hwsim radios of Linux 7.3: the NL80211_ATTR_FRAME of
// the NL80211_CMD_FRAME event delivering it to the station. hostapd sent it
// for `BSS_TM_REQ <sta> pref=1 abridged=1 valid_int=255 dialog_token=5
// neighbor=02:00:00:00:00:00,0x0000,115,36,9,0301ff
// neighbor=02:00:00:00:03:00,0x088f,115,36,9,030180`: each Neighbor Report
// element ends with a BSS Transition Candidate Preference subelement, 255
// for the first candidate and 128 for the second.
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
    assert_eq!(
        req.request_mode,
        Ieee80211BtmRequestMode::PreferredCandidateListIncluded
            | Ieee80211BtmRequestMode::Abridged
    );
    assert_eq!(req.disassoc_timer, 0);
    assert_eq!(req.validity_interval, 255);
    assert_eq!(req.bss_termination_duration, None);
    assert_eq!(req.session_info_url, None);
    assert_eq!(req.elements.len(), 2);
    let candidates: Vec<_> = req
        .candidates()
        .map(|c| {
            (
                c.bssid,
                c.bssid_info.bits(),
                c.channel,
                c.candidate_preference(),
            )
        })
        .collect();
    assert_eq!(
        candidates,
        vec![
            ([0x02, 0, 0, 0, 0, 0], 0, 36, Some(255)),
            ([0x02, 0, 0, 0, 0x03, 0], 0x088f, 36, Some(128)),
        ]
    );
    assert_eq!(emit(&parsed), raw);

    // The second Neighbor Report element is cut short: the frame is kept
    // as an unmodelled Action frame.
    let truncated = &raw[..60];
    assert!(Ieee80211ActionFrameBtmRequest::parse(truncated).is_err());
    let frame = Ieee80211ActionFrame::parse(truncated).unwrap();
    assert!(matches!(frame, Ieee80211ActionFrame::Other(_)));
    assert_eq!(emit(&frame), truncated);
}

// The BSS Transition Management Request hostapd sent for `BSS_TM_REQ <sta>
// disassoc_imminent=1 disassoc_timer=300 valid_int=20 dialog_token=6
// bss_term=0,5 url=http://example.com/wnm`, captured as above: the BSS
// terminates imminently, for 5 minutes, and no candidate is listed.
#[test]
fn test_parse_btm_request_bss_termination() {
    let raw = vec![
        0xd0, 0x00, 0x3c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x0a, 0x07, 0x06, 0x1c, 0x2c, 0x01, 0x14, 0x04, 0x0a, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x16, 0x68, 0x74, 0x74, 0x70,
        0x3a, 0x2f, 0x2f, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63,
        0x6f, 0x6d, 0x2f, 0x77, 0x6e, 0x6d,
    ];
    let mut expected = Ieee80211BtmRequest::new(
        6,
        Ieee80211BtmRequestMode::DisassociationImminent
            | Ieee80211BtmRequestMode::BssTerminationIncluded
            | Ieee80211BtmRequestMode::EssDisassociationImminent,
        300,
        20,
    );
    expected.bss_termination_duration =
        Some(Ieee80211BssTerminationDuration::new(0, 5));
    expected.session_info_url = Some(b"http://example.com/wnm".to_vec());

    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::BtmRequest(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(frame.request, expected);
    assert_eq!(emit(&parsed), raw);
    let built =
        Ieee80211ActionFrameBtmRequest::new(frame.header, expected.clone());
    assert_eq!(emit(&built), raw);

    // The BSS Termination Duration field, the URL Length field and the URL
    // field the Request Mode field announces are incomplete.
    for len in [42, 43, 65] {
        assert!(Ieee80211ActionFrameBtmRequest::parse(&raw[..len]).is_err());
    }

    // An optional field needs its Request Mode bit, and the reverse.
    let mut request = expected.clone();
    request.bss_termination_duration = None;
    assert_eq!(emit_err(&request), EncodeErrorKind::InvalidValue);
    let mut buf = Vec::new();
    let err = request.emit(&mut buf).unwrap_err();
    assert!(err
        .to_string()
        .contains("BSS Termination Duration field is missing"));
    let mut request = expected.clone();
    request.request_mode -= Ieee80211BtmRequestMode::EssDisassociationImminent;
    assert_eq!(emit_err(&request), EncodeErrorKind::InvalidValue);
    let mut buf = Vec::new();
    let err = request.emit(&mut buf).unwrap_err();
    assert!(err
        .to_string()
        .contains("Session Information URL field is present"));
    let mut request = expected;
    request.session_info_url = Some(vec![b'a'; 256]);
    assert_eq!(emit_err(&request), EncodeErrorKind::TooLarge);
}

// The BSS Transition Management Request hostapd sent in answer to the BSS
// Transition Management Query of `wpa_cli wnm_bss_query 10`, captured as
// above: Dialog Token 1, echoed from the query, and neither a Request Mode
// bit nor a candidate.
#[test]
fn test_parse_btm_request_no_candidates() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00,
        0x0a, 0x07, 0x01, 0x00, 0x00, 0x00, 0x01,
    ];
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::BtmRequest(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(
        frame.request,
        Ieee80211BtmRequest::new(1, Ieee80211BtmRequestMode::empty(), 0, 1)
    );
    assert_eq!(emit(&parsed), raw);

    // The Validity Interval field is missing.
    assert!(Ieee80211ActionFrameBtmRequest::parse(&raw[..30]).is_err());
}

// BSS Transition Management Responses of wpa_supplicant, captured on an
// `nlmon` interface while hostapd 2.12 and wpa_supplicant 2.12 ran on
// mac80211_hwsim radios of Linux 7.3: the NL80211_ATTR_FRAME of the
// NL80211_CMD_FRAME events delivering them to the AP. The accepting
// response names the target BSS, the rejecting one carries no Target BSSID
// field.
#[test]
fn test_parse_btm_response_accept() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x90, 0x01,
        0x0a, 0x08, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected =
        Ieee80211BtmResponse::new(1, Ieee80211BtmStatusCode::Accept, Some(AP));
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::BtmResponse(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(frame.response, expected);
    assert_eq!(emit(&expected), raw[26..]);
    assert_eq!(emit(&parsed), raw);
    let built = Ieee80211ActionFrameBtmResponse::new(frame.header, expected);
    assert_eq!(emit(&built), raw);
}

#[test]
fn test_parse_btm_response_reject() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb0, 0x01,
        0x0a, 0x08, 0x01, 0x01, 0x00,
    ];
    let expected = Ieee80211BtmResponse::new(
        1,
        Ieee80211BtmStatusCode::RejectUnspecified,
        None,
    );
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::BtmResponse(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(frame.response, expected);
    assert_eq!(emit(&expected), raw[26..]);
    assert_eq!(emit(&parsed), raw);

    // An accepting response must name the target BSS.
    let mut accept = raw[26..].to_vec();
    accept[1] = u8::from(Ieee80211BtmStatusCode::Accept);
    assert!(Ieee80211BtmResponse::parse(&accept).is_err());
    let accept =
        Ieee80211BtmResponse::new(1, Ieee80211BtmStatusCode::Accept, None);
    assert_eq!(emit_err(&accept), EncodeErrorKind::InvalidValue);
    // A rejecting one must not.
    let reject = Ieee80211BtmResponse::new(
        1,
        Ieee80211BtmStatusCode::RejectUnspecified,
        Some(AP),
    );
    assert_eq!(emit_err(&reject), EncodeErrorKind::InvalidValue);
}

// Captured as above, while hostapd sent `BSS_TM_REQ <sta> pref=1
// dialog_token=7`: the request sets the Preferred Candidate List Included
// bit but lists no candidate, so wpa_supplicant rejects it with BTM status
// code 7.
#[test]
fn test_parse_btm_response_no_suitable_candidates() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x0a, 0x08, 0x07, 0x07, 0x00,
    ];
    let expected = Ieee80211BtmResponse::new(
        7,
        Ieee80211BtmStatusCode::RejectNoSuitableCandidates,
        None,
    );
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::BtmResponse(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(frame.response, expected);
    assert_eq!(emit(&parsed), raw);

    // A reserved status code is kept.
    let mut reserved = raw[26..].to_vec();
    reserved[1] = 9;
    let response = Ieee80211BtmResponse::parse(&reserved).unwrap();
    assert_eq!(response.status, Ieee80211BtmStatusCode::Other(9));
    assert_eq!(emit(&response), reserved);
}

// The response wpa_supplicant sent to the request of
// test_parse_btm_request_candidates, captured as above. Having scanned
// within the last 10 seconds, wpa_supplicant lists the BSS it found as a
// candidate, with a BSS Transition Candidate Preference subelement of 255.
#[test]
fn test_parse_btm_response_candidates() {
    let raw = vec![
        0xd0, 0x00, 0x3c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x02,
        0x0a, 0x08, 0x05, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x34,
        0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x82, 0x08, 0x00, 0x00, 0x80,
        0x24, 0x07, 0x03, 0x01, 0xff,
    ];
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::BtmResponse(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    let resp = &frame.response;
    assert_eq!(resp.dialog_token, 5);
    assert_eq!(resp.status, Ieee80211BtmStatusCode::Accept);
    assert_eq!(resp.bss_termination_delay, 0);
    assert_eq!(resp.target_bssid, Some(AP));
    assert_eq!(resp.elements.len(), 1);
    let candidates: Vec<_> = resp
        .candidates()
        .map(|c| {
            (
                c.bssid,
                c.bssid_info.bits(),
                c.operating_class,
                c.channel,
                c.candidate_preference(),
            )
        })
        .collect();
    assert_eq!(
        candidates,
        vec![(
            AP,
            0x0882,
            Ieee80211OperatingClass::Global5GHz(128),
            36,
            Some(255)
        )]
    );
    assert_eq!(emit(&parsed), raw);

    // The Neighbor Report element is cut short: the frame is kept as an
    // unmodelled Action frame.
    let truncated = &raw[..52];
    assert!(Ieee80211ActionFrameBtmResponse::parse(truncated).is_err());
    let frame = Ieee80211ActionFrame::parse(truncated).unwrap();
    assert!(matches!(frame, Ieee80211ActionFrame::Other(_)));
    assert_eq!(emit(&frame), truncated);
}

#[test]
fn test_btm_action_numbers() {
    // Sanity: the action codes used on the wire (802.11-2020 Table
    // 9-459): 6 is the BTM Query, 7 the Request, 8 the Response.
    assert_eq!(Ieee80211BtmRequest::ACTION, 7);
    assert_eq!(Ieee80211BtmResponse::ACTION, 8);
    assert_eq!(Ieee80211BtmRequest::CATEGORY, 10);
}
