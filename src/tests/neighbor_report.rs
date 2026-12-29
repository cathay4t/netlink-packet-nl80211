// SPDX-License-Identifier: MIT

// Neighbor Report elements of Neighbor Report Response frames and a Neighbor
// Report subelement of a BSS Transition Management Request frame, captured
// on an `nlmon` interface while hostapd 2.12 and wpa_supplicant 2.12 ran on
// mac80211_hwsim radios of Linux 7.3.

use netlink_packet_core::{Emitable, Parseable};

use crate::{
    Ieee80211ApReachability, Ieee80211BssTerminationDuration,
    Ieee80211BssidInfo, Ieee80211CivicLocationType, Ieee80211Element,
    Ieee80211ElementMeasurementReport, Ieee80211ElementNeighborReport,
    Ieee80211Elements, Ieee80211LciMeasurementReport,
    Ieee80211LocationCivicMeasurementReport, Ieee80211MeasurementReportField,
    Ieee80211MeasurementReportMode, Ieee80211MeasurementSubelement,
    Ieee80211MeasurementType, Ieee80211NeighborReportSubelement,
    Ieee80211NeighborReportTsf, Ieee80211OperatingClass, Ieee80211PhyType,
    Ieee80211WideBandwidthChannel, Ieee80211WideBandwidthChannelWidth,
};

fn measurement_reports() -> (
    Ieee80211NeighborReportSubelement,
    Ieee80211NeighborReportSubelement,
) {
    let lci = Ieee80211NeighborReportSubelement::MeasurementReport(
        Ieee80211ElementMeasurementReport::new(
            1,
            Ieee80211MeasurementReportMode::empty(),
            Ieee80211MeasurementType::Lci,
            Ieee80211MeasurementReportField::Lci(
                Ieee80211LciMeasurementReport::new(
                    Some([
                        0x12, 0x98, 0xc0, 0xb5, 0x12, 0x92, 0x66, 0x66, 0xf6,
                        0xc2, 0xf1, 0x00, 0x1c, 0x00, 0x00, 0x41,
                    ]),
                    vec![Ieee80211MeasurementSubelement::new(
                        4,
                        vec![0x00, 0x00, 0xc0, 0x00, 0x12],
                    )],
                ),
            ),
        ),
    );
    let civic = Ieee80211NeighborReportSubelement::MeasurementReport(
        Ieee80211ElementMeasurementReport::new(
            2,
            Ieee80211MeasurementReportMode::empty(),
            Ieee80211MeasurementType::LocationCivic,
            Ieee80211MeasurementReportField::LocationCivic(
                Ieee80211LocationCivicMeasurementReport::new(
                    Ieee80211CivicLocationType::IetfRfc4776,
                    vec![
                        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
                        0x00, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                        0x11, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                    ],
                ),
            ),
        ),
    );
    (lci, civic)
}

fn emit(value: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    value.emit(&mut buf).unwrap();
    buf
}

fn reachable(flags: Ieee80211BssidInfo) -> Ieee80211BssidInfo {
    let mut bssid_info = flags;
    bssid_info.set_ap_reachability(Ieee80211ApReachability::Reachable);
    bssid_info
}

// The two Neighbor Report elements of the response of a VHT hostapd on 5 GHz
// channel 36 to a request for LCI and location civic reports: the neighbor
// 02:00:00:00:03:00 as set with `SET_NEIGHBOR`, whose report holds a TSF, a
// Condensed Country String, a BSS Transition Candidate Preference and a Wide
// Bandwidth Channel subelement, and the report hostapd makes of its own BSS.
// Both end with the LCI and location civic Measurement Report subelements.
#[test]
fn test_parse_neighbor_report_response_elements() {
    let raw = vec![
        0x34, 0x5c, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x8f, 0x08, 0x00, 0x00,
        0x73, 0x24, 0x09, 0x01, 0x04, 0x00, 0x00, 0x64, 0x00, 0x02, 0x02, 0x55,
        0x53, 0x03, 0x01, 0x80, 0x06, 0x03, 0x01, 0x2a, 0x00, 0x27, 0x1c, 0x01,
        0x00, 0x08, 0x00, 0x10, 0x12, 0x98, 0xc0, 0xb5, 0x12, 0x92, 0x66, 0x66,
        0xf6, 0xc2, 0xf1, 0x00, 0x1c, 0x00, 0x00, 0x41, 0x04, 0x05, 0x00, 0x00,
        0xc0, 0x00, 0x12, 0x27, 0x1d, 0x02, 0x00, 0x0b, 0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x99, 0x88, 0x77, 0x66, 0x55,
        0x44, 0x33, 0x22, 0x11, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x34, 0x4f,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaf, 0x08, 0x00, 0x00, 0x73, 0x24,
        0x07, 0x06, 0x03, 0x00, 0x24, 0x00, 0x27, 0x1c, 0x01, 0x00, 0x08, 0x00,
        0x10, 0x12, 0x98, 0xc0, 0xb5, 0x12, 0x92, 0x66, 0x66, 0xf6, 0xc2, 0xf1,
        0x00, 0x1c, 0x00, 0x00, 0x41, 0x04, 0x05, 0x00, 0x00, 0xc0, 0x00, 0x12,
        0x27, 0x1d, 0x02, 0x00, 0x0b, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0x00, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
        0x11, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];

    let mut neighbor = Ieee80211ElementNeighborReport::new(
        [0x02, 0x00, 0x00, 0x00, 0x03, 0x00],
        reachable(
            Ieee80211BssidInfo::Security
                | Ieee80211BssidInfo::KeyScope
                | Ieee80211BssidInfo::RadioMeasurement
                | Ieee80211BssidInfo::Ht,
        ),
        Ieee80211OperatingClass::Global5GHz(115),
        36,
        Ieee80211PhyType::Vht,
    );
    neighbor.subelements = vec![
        Ieee80211NeighborReportSubelement::Tsf(
            Ieee80211NeighborReportTsf::new(0, 100),
        ),
        Ieee80211NeighborReportSubelement::CondensedCountryString(*b"US"),
        Ieee80211NeighborReportSubelement::BssTransitionCandidatePreference(
            128,
        ),
        Ieee80211NeighborReportSubelement::WideBandwidthChannel(
            Ieee80211WideBandwidthChannel::new(
                Ieee80211WideBandwidthChannelWidth::Mhz40,
                42,
                0,
            ),
        ),
    ];
    let (lci, civic) = measurement_reports();
    neighbor.subelements.push(lci.clone());
    neighbor.subelements.push(civic.clone());
    let mut own = Ieee80211ElementNeighborReport::new(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
        reachable(
            Ieee80211BssidInfo::Security
                | Ieee80211BssidInfo::KeyScope
                | Ieee80211BssidInfo::Qos
                | Ieee80211BssidInfo::RadioMeasurement
                | Ieee80211BssidInfo::Ht,
        ),
        Ieee80211OperatingClass::Global5GHz(115),
        36,
        Ieee80211PhyType::Ht,
    );
    own.subelements =
        vec![Ieee80211NeighborReportSubelement::WideBandwidthChannel(
            Ieee80211WideBandwidthChannel::new(
                Ieee80211WideBandwidthChannelWidth::Mhz20,
                36,
                0,
            ),
        )];
    own.subelements.push(lci);
    own.subelements.push(civic);
    assert_eq!(neighbor.candidate_preference(), Some(128));
    assert_eq!(own.candidate_preference(), None);

    let elements = Ieee80211Elements(vec![
        Ieee80211Element::NeighborReport(neighbor),
        Ieee80211Element::NeighborReport(own),
    ]);
    assert_eq!(Ieee80211Elements::parse(&raw).unwrap(), elements);
    assert_eq!(emit(&elements), raw);
}

// The Neighbor Report element of the response of an EHT hostapd on 2.4 GHz
// channel 6 to a request without options: the report of its own BSS, with
// the Extremely High Throughput bit of the BSSID Information field set.
#[test]
fn test_parse_neighbor_report_eht() {
    let raw = vec![
        0x34, 0x12, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaf, 0x48, 0x20, 0x00,
        0x51, 0x06, 0x0e, 0x06, 0x03, 0x00, 0x06, 0x00,
    ];

    let mut expected = Ieee80211ElementNeighborReport::new(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
        reachable(
            Ieee80211BssidInfo::Security
                | Ieee80211BssidInfo::KeyScope
                | Ieee80211BssidInfo::Qos
                | Ieee80211BssidInfo::RadioMeasurement
                | Ieee80211BssidInfo::Ht
                | Ieee80211BssidInfo::He
                | Ieee80211BssidInfo::Eht,
        ),
        Ieee80211OperatingClass::Global2_4GHz(81),
        6,
        Ieee80211PhyType::He,
    );
    expected.subelements =
        vec![Ieee80211NeighborReportSubelement::WideBandwidthChannel(
            Ieee80211WideBandwidthChannel::new(
                Ieee80211WideBandwidthChannelWidth::Mhz20,
                6,
                0,
            ),
        )];

    let element = Ieee80211Element::parse(&raw).unwrap();
    let Ieee80211Element::NeighborReport(report) = &element else {
        panic!("not a Neighbor Report element: {element:?}");
    };
    assert_eq!(report, &expected);
    assert_eq!(
        report.bssid_info.ap_reachability(),
        Ieee80211ApReachability::Reachable
    );
    assert_eq!(emit(&element), raw);

    // The body needs the 13 octets of the fields before the subelements.
    assert!(Ieee80211ElementNeighborReport::parse(&raw[2..14]).is_err());
    // A subelement shorter than its Length field is an error.
    assert!(Ieee80211ElementNeighborReport::parse(&raw[2..19]).is_err());
}

// The BSS Termination Duration field of the BSS Transition Management
// Request frame hostapd sends for `BSS_TM_REQ <sta> disassoc_imminent=1
// disassoc_timer=300 valid_int=20 dialog_token=6 bss_term=0,5
// url=http://example.com/wnm`: a BSS Termination Duration subelement saying
// that the BSS terminates imminently, for 5 minutes.
#[test]
fn test_parse_bss_termination_duration() {
    let raw = vec![
        0x04, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00,
    ];

    let expected = Ieee80211NeighborReportSubelement::BssTerminationDuration(
        Ieee80211BssTerminationDuration::new(0, 5),
    );
    assert_eq!(
        Ieee80211NeighborReportSubelement::parse(&raw).unwrap(),
        expected
    );
    assert_eq!(emit(&expected), raw);

    // The Duration field is incomplete.
    assert!(Ieee80211BssTerminationDuration::parse(&raw[2..11]).is_err());
    assert!(Ieee80211NeighborReportSubelement::parse(&raw[..11]).is_err());
}
