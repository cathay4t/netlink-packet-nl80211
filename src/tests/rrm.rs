// SPDX-License-Identifier: MIT

// Neighbor Report Request and Response frames, captured on an `nlmon`
// interface while hostapd 2.12 and wpa_supplicant 2.12 ran on
// mac80211_hwsim radios of Linux 7.3: the NL80211_ATTR_FRAME of the
// NL80211_CMD_FRAME events delivering them. The Neighbor Report elements
// are tested in neighbor_report.rs.

use netlink_packet_core::{Emitable, Parseable};

use crate::{
    Ieee80211ActionFrame, Ieee80211ActionFrameNeighborReportRequest,
    Ieee80211ActionFrameNeighborReportResponse, Ieee80211CivicLocationType,
    Ieee80211Element, Ieee80211ElementMeasurementRequest,
    Ieee80211LciMeasurementRequest, Ieee80211LocationCivicMeasurementRequest,
    Ieee80211LocationServiceIntervalUnits, Ieee80211LocationSubject,
    Ieee80211MeasurementRequestField, Ieee80211MeasurementRequestMode,
    Ieee80211MeasurementSubelement, Ieee80211MeasurementType,
    Ieee80211NeighborReportRequest, Nl80211Ssid,
};

const AP: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];

fn emit(frame: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    frame.emit(&mut buf).unwrap();
    buf
}

// The request wpa_supplicant sent for `NEIGHBOR_REP_REQUEST`: a Dialog Token
// field alone.
#[test]
fn test_parse_neighbor_report_request() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x01,
        0x05, 0x04, 0x01,
    ];
    let expected = Ieee80211NeighborReportRequest::new(1);
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::NeighborReportRequest(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(frame.request, expected);
    assert_eq!(emit(&parsed), raw);
    let built =
        Ieee80211ActionFrameNeighborReportRequest::new(frame.header, expected);
    assert_eq!(emit(&built), raw);
}

// The request wpa_supplicant sent for `NEIGHBOR_REP_REQUEST
// ssid="nlcap-wnm" lci civic`: an SSID element, then the LCI and Location
// Civic Measurement Request elements.
#[test]
fn test_parse_neighbor_report_request_ssid_lci_civic() {
    let raw = vec![
        0xd0, 0x00, 0x3c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01,
        0x05, 0x04, 0x01, 0x00, 0x09, 0x6e, 0x6c, 0x63, 0x61, 0x70, 0x2d, 0x77,
        0x6e, 0x6d, 0x26, 0x08, 0x01, 0x00, 0x08, 0x01, 0x04, 0x02, 0xff, 0xff,
        0x26, 0x08, 0x02, 0x00, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut expected = Ieee80211NeighborReportRequest::new(1);
    expected.elements = vec![
        Ieee80211Element::Ssid(Nl80211Ssid::new("nlcap-wnm").unwrap()),
        // Measurement Token 1, Measurement Type LCI (8), Location Subject
        // Remote (1) and a Maximum Age subelement of 0xffff.
        Ieee80211Element::MeasurementRequest(
            Ieee80211ElementMeasurementRequest::new(
                1,
                Ieee80211MeasurementRequestMode::empty(),
                Ieee80211MeasurementType::Lci,
                Ieee80211MeasurementRequestField::Lci(
                    Ieee80211LciMeasurementRequest::new(
                        Ieee80211LocationSubject::Remote,
                        vec![Ieee80211MeasurementSubelement::new(
                            4,
                            vec![0xff, 0xff],
                        )],
                    ),
                ),
            ),
        ),
        // Measurement Token 2, Measurement Type Location Civic (11),
        // Location Subject Remote (1), Civic Location Type IETF RFC 4776
        // (0) and a Location Service Interval of 0 seconds: one report.
        Ieee80211Element::MeasurementRequest(
            Ieee80211ElementMeasurementRequest::new(
                2,
                Ieee80211MeasurementRequestMode::empty(),
                Ieee80211MeasurementType::LocationCivic,
                Ieee80211MeasurementRequestField::LocationCivic(
                    Ieee80211LocationCivicMeasurementRequest::new(
                        Ieee80211LocationSubject::Remote,
                        Ieee80211CivicLocationType::IetfRfc4776,
                        Ieee80211LocationServiceIntervalUnits::Seconds,
                        0,
                    ),
                ),
            ),
        ),
    ];
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::NeighborReportRequest(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    assert_eq!(frame.request, expected);
    assert_eq!(emit(&parsed), raw);
    let built =
        Ieee80211ActionFrameNeighborReportRequest::new(frame.header, expected);
    assert_eq!(emit(&built), raw);

    // The Location Civic Measurement Request element is cut short: the
    // frame is kept as an unmodelled Action frame.
    let truncated = &raw[..57];
    assert!(
        Ieee80211ActionFrameNeighborReportRequest::parse(truncated).is_err()
    );
    let frame = Ieee80211ActionFrame::parse(truncated).unwrap();
    assert!(matches!(frame, Ieee80211ActionFrame::Other(_)));
    assert_eq!(emit(&frame), truncated);
}

// The response of an EHT hostapd on 2.4 GHz channel 6 to the request of
// test_parse_neighbor_report_request: the report of its own BSS.
#[test]
fn test_parse_enable_measurement_request_without_field() {
    let raw = vec![0x26, 0x03, 0x01, 0x02, 0x08];
    let parsed = Ieee80211Element::parse(&raw).unwrap();
    let Ieee80211Element::MeasurementRequest(request) = &parsed else {
        panic!("unexpected element: {parsed:?}");
    };
    assert_eq!(
        request.request_mode,
        Ieee80211MeasurementRequestMode::Enable
    );
    assert_eq!(request.measurement_type, Ieee80211MeasurementType::Lci);
    assert_eq!(
        request.request,
        Ieee80211MeasurementRequestField::Other(Vec::new())
    );
    assert_eq!(emit(&parsed), raw);
}

#[test]
fn test_parse_neighbor_report_response() {
    let raw = vec![
        0xd0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00,
        0x05, 0x05, 0x01, 0x34, 0x12, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaf,
        0x48, 0x20, 0x00, 0x51, 0x06, 0x0e, 0x06, 0x03, 0x00, 0x06, 0x00,
    ];
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::NeighborReportResponse(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    let resp = &frame.response;
    assert_eq!(resp.dialog_token, 1);
    assert_eq!(resp.elements.len(), 1);
    let bssids: Vec<_> = resp.neighbor_reports().map(|r| r.bssid).collect();
    assert_eq!(bssids, vec![AP]);
    assert_eq!(emit(&parsed), raw);
    let built = Ieee80211ActionFrameNeighborReportResponse::new(
        frame.header,
        resp.clone(),
    );
    assert_eq!(emit(&built), raw);

    // Without its Dialog Token field, the frame is kept as an unmodelled
    // Action frame.
    let truncated = &raw[..26];
    assert!(
        Ieee80211ActionFrameNeighborReportResponse::parse(truncated).is_err()
    );
    let frame = Ieee80211ActionFrame::parse(truncated).unwrap();
    assert!(matches!(frame, Ieee80211ActionFrame::Other(_)));
    assert_eq!(emit(&frame), truncated);
}

// The response of a VHT hostapd on 5 GHz channel 36 to the request of
// test_parse_neighbor_report_request_ssid_lci_civic: the neighbor set with
// `SET_NEIGHBOR`, then the report hostapd makes of its own BSS.
#[test]
fn test_parse_neighbor_report_response_lci_civic() {
    let raw = vec![
        0xd0, 0x00, 0x3c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb0, 0x00,
        0x05, 0x05, 0x01, 0x34, 0x5c, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x8f,
        0x08, 0x00, 0x00, 0x73, 0x24, 0x09, 0x01, 0x04, 0x00, 0x00, 0x64, 0x00,
        0x02, 0x02, 0x55, 0x53, 0x03, 0x01, 0x80, 0x06, 0x03, 0x01, 0x2a, 0x00,
        0x27, 0x1c, 0x01, 0x00, 0x08, 0x00, 0x10, 0x12, 0x98, 0xc0, 0xb5, 0x12,
        0x92, 0x66, 0x66, 0xf6, 0xc2, 0xf1, 0x00, 0x1c, 0x00, 0x00, 0x41, 0x04,
        0x05, 0x00, 0x00, 0xc0, 0x00, 0x12, 0x27, 0x1d, 0x02, 0x00, 0x0b, 0x00,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x34, 0x4f, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaf, 0x08, 0x00,
        0x00, 0x73, 0x24, 0x07, 0x06, 0x03, 0x00, 0x24, 0x00, 0x27, 0x1c, 0x01,
        0x00, 0x08, 0x00, 0x10, 0x12, 0x98, 0xc0, 0xb5, 0x12, 0x92, 0x66, 0x66,
        0xf6, 0xc2, 0xf1, 0x00, 0x1c, 0x00, 0x00, 0x41, 0x04, 0x05, 0x00, 0x00,
        0xc0, 0x00, 0x12, 0x27, 0x1d, 0x02, 0x00, 0x0b, 0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x99, 0x88, 0x77, 0x66, 0x55,
        0x44, 0x33, 0x22, 0x11, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];
    let parsed = Ieee80211ActionFrame::parse(&raw).unwrap();
    let Ieee80211ActionFrame::NeighborReportResponse(frame) = &parsed else {
        panic!("unexpected variant: {parsed:?}");
    };
    let resp = &frame.response;
    assert_eq!(resp.dialog_token, 1);
    assert_eq!(resp.elements.len(), 2);
    let bssids: Vec<_> = resp.neighbor_reports().map(|r| r.bssid).collect();
    assert_eq!(bssids, vec![[0x02, 0x00, 0x00, 0x00, 0x03, 0x00], AP]);
    assert_eq!(emit(&parsed), raw);

    // The second Neighbor Report element is cut short: the frame is kept as
    // an unmodelled Action frame.
    let truncated = &raw[..201];
    assert!(
        Ieee80211ActionFrameNeighborReportResponse::parse(truncated).is_err()
    );
    let frame = Ieee80211ActionFrame::parse(truncated).unwrap();
    assert!(matches!(frame, Ieee80211ActionFrame::Other(_)));
    assert_eq!(emit(&frame), truncated);
}
