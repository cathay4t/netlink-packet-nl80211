// SPDX-License-Identifier: MIT

use std::net::Ipv4Addr;

use netlink_packet_core::{DefaultNla, Nla, NlaBuffer, Parseable};

use crate::{
    Nl80211Attr, Nl80211PacketPattern, Nl80211PacketPatternAttr,
    Nl80211PatternSupport, Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr,
    Nl80211SchedScanPlan, Nl80211SchedScanPlanAttr, Nl80211Ssid,
    Nl80211WowlanNetDetectMatch, Nl80211WowlanTcpAttr, Nl80211WowlanTcpDataSeq,
    Nl80211WowlanTcpDataToken, Nl80211WowlanTcpDataTokenFeature,
    Nl80211WowlanTcpSupport, Nl80211WowlanTrigger, Nl80211WowlanTriggerSupport,
};

fn assert_roundtrip(expected: &Nl80211Attr, raw: &[u8]) {
    assert_eq!(
        expected,
        &Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_wowlan_tcp_fixed_fields_require_exact_sizes() {
    for attr in [
        Nl80211WowlanTcpAttr::SrcIpv4(Ipv4Addr::LOCALHOST),
        Nl80211WowlanTcpAttr::DstMac([2; 6]),
        Nl80211WowlanTcpAttr::DataPayloadSeq(Nl80211WowlanTcpDataSeq::default()),
    ] {
        let mut buf = Vec::new();
        attr.emit(&mut buf).unwrap();
        let nla = NlaBuffer::new(&buf).unwrap();
        assert_eq!(Nl80211WowlanTcpAttr::parse(&nla).unwrap(), attr);
        let len = nla.value().len();
        for invalid in [len - 1, len + 1] {
            let mut buf = Vec::new();
            DefaultNla::new(attr.kind(), vec![0; invalid])
                .emit(&mut buf)
                .unwrap();
            assert!(Nl80211WowlanTcpAttr::parse(
                &NlaBuffer::new(&buf).unwrap()
            )
            .is_err());
        }
    }
}

// NL80211_ATTR_WOWLAN_TRIGGERS of the `NL80211_CMD_SET_WOWLAN` request sent
// by `iw phy <phy> wowlan enable any disconnect magic-packet
// gtk-rekey-failure eap-identity-request 4way-handshake rfkill-release
// patterns 11:22:33:44 +2:aa:bb:cc` (iw 6.17), captured on an `nlmon`
// interface on Linux 7.3.
#[test]
fn test_captured_set_wowlan_triggers() {
    let raw = vec![
        0x5c, 0x00, 0x75, 0x80, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02, 0x00,
        0x04, 0x00, 0x03, 0x00, 0x04, 0x00, 0x06, 0x00, 0x04, 0x00, 0x07, 0x00,
        0x04, 0x00, 0x08, 0x00, 0x04, 0x00, 0x09, 0x00, 0x3c, 0x00, 0x04, 0x00,
        0x1c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00, 0x0f, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x11, 0x22, 0x33, 0x44, 0x08, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x0f, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x02, 0xaa, 0xbb, 0xcc,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let pattern = |pattern: &[u8]| {
        Nl80211PacketPattern(vec![
            Nl80211PacketPatternAttr::Mask(vec![0x0f]),
            Nl80211PacketPatternAttr::Pattern(pattern.to_vec()),
            Nl80211PacketPatternAttr::Offset(0),
        ])
    };
    let expected = Nl80211Attr::WowlanTriggers(vec![
        Nl80211WowlanTrigger::Any,
        Nl80211WowlanTrigger::Disconnect,
        Nl80211WowlanTrigger::MagicPkt,
        Nl80211WowlanTrigger::GtkRekeyFailure,
        Nl80211WowlanTrigger::EapIdentRequest,
        Nl80211WowlanTrigger::FourWayHandshake,
        Nl80211WowlanTrigger::RfkillRelease,
        Nl80211WowlanTrigger::PktPattern(vec![
            pattern(&[0x11, 0x22, 0x33, 0x44]),
            pattern(&[0x02, 0xaa, 0xbb, 0xcc]),
        ]),
    ]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );

    // iw sets NLA_F_NESTED on the triggers and on each pattern. The kernel
    // does not require it and leaves it out, like the emission.
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    let mut kernel_style = raw.clone();
    for i in [3, 39, 67] {
        kernel_style[i] &= !0x80;
    }
    assert_eq!(buf, kernel_style);
}

// NL80211_WOWLAN_TRIG_PKT_PATTERN of the `NL80211_CMD_GET_WOWLAN` reply
// after `iw phy <phy> wowlan enable ... patterns 12+08:06 ff:ff:-:-:ff:ff`
// (iw 6.17). The wiphy was registered by a test module advertising every
// WoWLAN trigger, as mac80211_hwsim supports none; captured on an `nlmon`
// interface on Linux 7.3.
#[test]
fn test_captured_get_wowlan_pkt_pattern() {
    let raw = vec![
        0x40, 0x00, 0x04, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x05, 0x00, 0x01, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x08, 0x06, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x20, 0x00, 0x02, 0x00,
        0x05, 0x00, 0x01, 0x00, 0x33, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x02, 0x00,
        0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211WowlanTrigger::PktPattern(vec![
        // The EtherType 0x0806 (ARP), at offset 12.
        Nl80211PacketPattern(vec![
            Nl80211PacketPatternAttr::Mask(vec![0x03]),
            Nl80211PacketPatternAttr::Pattern(vec![0x08, 0x06]),
            Nl80211PacketPatternAttr::Offset(12),
        ]),
        // ff:ff:-:-:ff:ff, the mask skips the third and fourth octet.
        Nl80211PacketPattern(vec![
            Nl80211PacketPatternAttr::Mask(vec![0x33]),
            Nl80211PacketPatternAttr::Pattern(vec![
                0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
            ]),
            Nl80211PacketPatternAttr::Offset(0),
        ]),
    ]);
    assert_eq!(
        expected,
        Nl80211WowlanTrigger::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_WOWLAN_TRIGGERS of the `NL80211_CMD_SET_WOWLAN` notification
// of the kernel after a wakeup by the second configured packet pattern,
// reported through cfg80211_report_wowlan_wakeup() by a test module on a
// mac80211_hwsim interface; captured on an `nlmon` interface on Linux 7.3.
#[test]
fn test_captured_wowlan_wakeup_pkt_pattern() {
    let raw = vec![
        0x0c, 0x00, 0x75, 0x00, 0x08, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    assert_roundtrip(
        &Nl80211Attr::WowlanTriggers(vec![
            Nl80211WowlanTrigger::PktPatternIndex(1),
        ]),
        &raw,
    );
}

// NL80211_ATTR_WOWLAN_TRIGGERS of the `NL80211_CMD_GET_WOWLAN` reply after
// `iw phy <phy> wowlan enable net-detect scan_plans 10:3 60 delay 1 matches
// ssid nlcap-hidden active ssid nlcap-hidden randomise` (iw 6.17). Without
// frequencies in the request, the kernel scans every channel of the wiphy,
// which was registered by a test module advertising every WoWLAN trigger.
// Captured on an `nlmon` interface on Linux 7.3.
#[test]
fn test_captured_get_wowlan_net_detect() {
    let raw = vec![
        0x68, 0x00, 0x75, 0x00, 0x64, 0x00, 0x12, 0x00, 0x08, 0x00, 0xdc, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x2c, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x6c, 0x09, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x85, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x9e, 0x09, 0x00, 0x00, 0x18, 0x00, 0x84, 0x00,
        0x14, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x63, 0x61,
        0x70, 0x2d, 0x68, 0x69, 0x64, 0x64, 0x65, 0x6e, 0x24, 0x00, 0xe1, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x00, 0x0a, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x3c, 0x00, 0x00, 0x00,
    ];
    let expected =
        Nl80211Attr::WowlanTriggers(vec![Nl80211WowlanTrigger::NetDetect(
            vec![
                Nl80211Attr::SchedScanDelay(1),
                Nl80211Attr::ScanFrequencies(vec![2412, 2437, 2462]),
                Nl80211Attr::SchedScanMatch(vec![Nl80211SchedScanMatch(vec![
                    Nl80211SchedScanMatchAttr::Ssid(
                        Nl80211Ssid::new("nlcap-hidden").unwrap(),
                    ),
                ])]),
                Nl80211Attr::SchedScanPlans(vec![
                    Nl80211SchedScanPlan(vec![
                        Nl80211SchedScanPlanAttr::Interval(10),
                        Nl80211SchedScanPlanAttr::Iterations(3),
                    ]),
                    Nl80211SchedScanPlan(vec![
                        Nl80211SchedScanPlanAttr::Interval(60),
                    ]),
                ]),
            ],
        )]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );

    // Like wpa_supplicant, the emission numbers the match sets and the scan
    // plans from 1 and sets NLA_F_NESTED on them and on their arrays. The
    // kernel numbers the match sets from 0 and sets no NLA_F_NESTED.
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    let mut emitted = raw.clone();
    emitted[47] |= 0x80; // NL80211_ATTR_SCHED_SCAN_MATCH
    emitted[50] = 0x01; // the match set
    emitted[51] |= 0x80;
    emitted[71] |= 0x80; // NL80211_ATTR_SCHED_SCAN_PLANS
    emitted[75] |= 0x80; // the scan plans
    emitted[95] |= 0x80;
    assert_eq!(buf, emitted);
}

// NL80211_ATTR_WOWLAN_TRIGGERS of the `NL80211_CMD_SET_WOWLAN` notifications
// of the kernel after a wakeup by the detection of two networks, and after
// a net-detect wakeup without details. Reported through
// cfg80211_report_wowlan_wakeup() by a test module on a mac80211_hwsim
// interface; captured on an `nlmon` interface on Linux 7.3.
#[test]
fn test_captured_wowlan_wakeup_net_detect() {
    let raw = vec![
        0x50, 0x00, 0x75, 0x00, 0x4c, 0x00, 0x13, 0x00, 0x20, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x34, 0x00, 0x6e, 0x6c, 0x63, 0x61, 0x70, 0x2d, 0x68, 0x69,
        0x64, 0x64, 0x65, 0x6e, 0x0c, 0x00, 0x2c, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x85, 0x09, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x0d, 0x00, 0x34, 0x00,
        0x6e, 0x6c, 0x63, 0x61, 0x70, 0x2d, 0x73, 0x61, 0x65, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x2c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x6c, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x9e, 0x09, 0x00, 0x00,
    ];
    assert_roundtrip(
        &Nl80211Attr::WowlanTriggers(vec![
            Nl80211WowlanTrigger::NetDetectResults(vec![
                Nl80211WowlanNetDetectMatch(vec![
                    Nl80211Attr::Ssid(
                        Nl80211Ssid::new("nlcap-hidden").unwrap(),
                    ),
                    Nl80211Attr::ScanFrequencies(vec![2437]),
                ]),
                Nl80211WowlanNetDetectMatch(vec![
                    Nl80211Attr::Ssid(Nl80211Ssid::new("nlcap-sae").unwrap()),
                    Nl80211Attr::ScanFrequencies(vec![2412, 2462]),
                ]),
            ]),
        ]),
        &raw,
    );

    let raw = vec![0x08, 0x00, 0x75, 0x00, 0x04, 0x00, 0x13, 0x00];
    assert_roundtrip(
        &Nl80211Attr::WowlanTriggers(vec![
            Nl80211WowlanTrigger::NetDetectResults(vec![]),
        ]),
        &raw,
    );
}

// NL80211_ATTR_WOWLAN_TRIGGERS of `NL80211_CMD_SET_WOWLAN` notifications of
// the kernel after wakeups reported through cfg80211_report_wowlan_wakeup()
// by a test module on a mac80211_hwsim interface; captured on an `nlmon`
// interface on Linux 7.3.
#[test]
fn test_captured_wowlan_wakeup_reasons() {
    // A disconnection by the deauthentication frame which caused the wakeup.
    let raw = vec![
        0x30, 0x00, 0x75, 0x00, 0x04, 0x00, 0x02, 0x00, 0x08, 0x00, 0x0b, 0x00,
        0x1a, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x0a, 0x00, 0xc0, 0x00, 0x3a, 0x01,
        0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];
    assert_roundtrip(
        &Nl80211Attr::WowlanTriggers(vec![
            Nl80211WowlanTrigger::Disconnect,
            Nl80211WowlanTrigger::WakeupPkt80211Len(26),
            Nl80211WowlanTrigger::WakeupPkt80211(raw[20..46].to_vec()),
        ]),
        &raw,
    );

    // The first 64 octets of the 113-octet 802.3 frame holding message 1 of
    // the 4-way handshake.
    let raw = vec![
        0x54, 0x00, 0x75, 0x00, 0x04, 0x00, 0x08, 0x00, 0x08, 0x00, 0x0d, 0x00,
        0x71, 0x00, 0x00, 0x00, 0x44, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0x8e, 0x02, 0x03,
        0x00, 0x5f, 0x02, 0x00, 0x8a, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x35, 0x88, 0x74, 0xfb, 0x79, 0x35, 0xe4, 0xae, 0xbc,
        0x0c, 0x67, 0x57, 0x11, 0xe4, 0xec, 0xb7, 0xc5, 0xb1, 0xe3, 0x91, 0x0e,
        0xe0, 0x3d, 0xb4, 0x77, 0xef, 0xd9, 0x85, 0xc7, 0xc0, 0x64, 0xc6, 0x00,
    ];
    assert_roundtrip(
        &Nl80211Attr::WowlanTriggers(vec![
            Nl80211WowlanTrigger::FourWayHandshake,
            Nl80211WowlanTrigger::WakeupPkt8023Len(113),
            Nl80211WowlanTrigger::WakeupPkt8023(raw[20..].to_vec()),
        ]),
        &raw,
    );

    let raw_tcp_match = [0x08, 0x00, 0x75, 0x00, 0x04, 0x00, 0x0f, 0x00];
    let raw_tcp_conn_lost = [0x08, 0x00, 0x75, 0x00, 0x04, 0x00, 0x10, 0x00];
    let raw_tcp_no_more_tokens =
        [0x08, 0x00, 0x75, 0x00, 0x04, 0x00, 0x11, 0x00];
    let raw_unprotected_deauth =
        [0x08, 0x00, 0x75, 0x00, 0x04, 0x00, 0x14, 0x00];
    for (raw, trigger) in [
        (raw_tcp_match, Nl80211WowlanTrigger::WakeupTcpMatch),
        (raw_tcp_conn_lost, Nl80211WowlanTrigger::WakeupTcpConnLost),
        (
            raw_tcp_no_more_tokens,
            Nl80211WowlanTrigger::WakeupTcpNoMoreTokens,
        ),
        (
            raw_unprotected_deauth,
            Nl80211WowlanTrigger::UnprotectedDeauthDisassoc,
        ),
    ] {
        assert_roundtrip(&Nl80211Attr::WowlanTriggers(vec![trigger]), &raw);
    }
}

// NL80211_WOWLAN_TRIG_TCP_CONNECTION of the `NL80211_CMD_GET_WOWLAN` reply
// after `iw phy <phy> wowlan enable ... tcp <file>` (iw 6.17), the file
// holding:
//
//     source=192.168.100.2:40000
//     dest=192.168.100.1:5000@02:00:00:00:00:00
//     data=00:00:00:00:00:00:00:00:de:ad:be:ef
//     data.interval=10
//     wake=ca:fe:-:01
//     data.seq=4,0,1
//     data.tok=4,4,aa:bb:cc:dd:ee:ff:00:11
//
// The wiphy was registered by a test module advertising every WoWLAN
// trigger, as mac80211_hwsim supports none; captured on an `nlmon` interface
// on Linux 7.3.
#[test]
fn test_captured_get_wowlan_tcp_connection() {
    let raw = vec![
        0x7c, 0x00, 0x0e, 0x00, 0x08, 0x00, 0x01, 0x00, 0xc0, 0xa8, 0x64, 0x02,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0xa8, 0x64, 0x01, 0x0a, 0x00, 0x03, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00,
        0x40, 0x9c, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x88, 0x13, 0x00, 0x00,
        0x10, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xde, 0xad, 0xbe, 0xef, 0x08, 0x00, 0x09, 0x00, 0x0a, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0a, 0x00, 0xca, 0xfe, 0x00, 0x01, 0x05, 0x00, 0x0b, 0x00,
        0x0b, 0x00, 0x00, 0x00, 0x10, 0x00, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x14, 0x00, 0x08, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff, 0x00, 0x11,
    ];
    let expected = Nl80211WowlanTrigger::TcpConnection(vec![
        Nl80211WowlanTcpAttr::SrcIpv4(Ipv4Addr::new(192, 168, 100, 2)),
        Nl80211WowlanTcpAttr::DstIpv4(Ipv4Addr::new(192, 168, 100, 1)),
        Nl80211WowlanTcpAttr::DstMac([0x02, 0x00, 0x00, 0x00, 0x00, 0x00]),
        Nl80211WowlanTcpAttr::SrcPort(40000),
        Nl80211WowlanTcpAttr::DstPort(5000),
        Nl80211WowlanTcpAttr::DataPayload(vec![
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe,
            0xef,
        ]),
        Nl80211WowlanTcpAttr::DataInterval(10),
        Nl80211WowlanTcpAttr::WakePayload(vec![0xca, 0xfe, 0x00, 0x01]),
        // The mask skips the third octet.
        Nl80211WowlanTcpAttr::WakeMask(vec![0x0b]),
        // A 4-octet sequence number starting from 1 overwrites the first
        // four zeroes of the payload, and 4-octet tokens the next four.
        Nl80211WowlanTcpAttr::DataPayloadSeq(Nl80211WowlanTcpDataSeq {
            start: 1,
            offset: 0,
            len: 4,
        }),
        Nl80211WowlanTcpAttr::DataPayloadToken(Nl80211WowlanTcpDataToken {
            offset: 4,
            len: 4,
            token_stream: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11],
        }),
    ]);
    assert_eq!(
        expected,
        Nl80211WowlanTrigger::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_WOWLAN_TRIGGERS_SUPPORTED of an MT7921U USB adapter, captured
// on an `nlmon` interface while `iw phy` ran on Linux 7.3: it wakes up on
// disconnect, on a magic packet and on one pattern of 1 to 128 octets, can do
// GTK rekeying and handles up to 10 net-detect match sets.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wowlan_triggers_supported() {
    let raw = vec![
        0x2c, 0x00, 0x76, 0x00, 0x04, 0x00, 0x02, 0x00, 0x04, 0x00, 0x03, 0x00,
        0x04, 0x00, 0x05, 0x00, 0x14, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x12, 0x00, 0x0a, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::WowlanTriggersSupported(vec![
        Nl80211WowlanTriggerSupport::Disconnect,
        Nl80211WowlanTriggerSupport::MagicPkt,
        Nl80211WowlanTriggerSupport::GtkRekeySupported,
        Nl80211WowlanTriggerSupport::PktPattern(Nl80211PatternSupport {
            max_patterns: 1,
            min_pattern_len: 1,
            max_pattern_len: 128,
            max_pkt_offset: 0,
        }),
        Nl80211WowlanTriggerSupport::NetDetect(10),
    ]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);

    // The pattern support is the 16-octet struct nl80211_pattern_support.
    assert!(Nl80211PatternSupport::parse(&raw[20..35]).is_err());
}

// NL80211_ATTR_WOWLAN_TRIGGERS_SUPPORTED of a wiphy registered by a test
// module advertising every WoWLAN trigger, as mac80211_hwsim supports none;
// captured on an `nlmon` interface while `iw phy <phy> info` ran on Linux
// 7.3.
#[test]
fn test_captured_wowlan_triggers_supported_tcp() {
    let raw = vec![
        0x78, 0x00, 0x76, 0x00, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02, 0x00,
        0x04, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x04, 0x00, 0x06, 0x00,
        0x04, 0x00, 0x07, 0x00, 0x04, 0x00, 0x08, 0x00, 0x04, 0x00, 0x09, 0x00,
        0x14, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x08, 0x00, 0x12, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x38, 0x00, 0x0e, 0x00, 0x08, 0x00, 0x06, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x07, 0x00, 0x10, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00,
        0x3c, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x20, 0x00, 0x00, 0x00,
    ];
    assert_roundtrip(
        &Nl80211Attr::WowlanTriggersSupported(vec![
            Nl80211WowlanTriggerSupport::Any,
            Nl80211WowlanTriggerSupport::Disconnect,
            Nl80211WowlanTriggerSupport::MagicPkt,
            Nl80211WowlanTriggerSupport::GtkRekeySupported,
            Nl80211WowlanTriggerSupport::GtkRekeyFailure,
            Nl80211WowlanTriggerSupport::EapIdentRequest,
            Nl80211WowlanTriggerSupport::FourWayHandshake,
            Nl80211WowlanTriggerSupport::RfkillRelease,
            Nl80211WowlanTriggerSupport::PktPattern(Nl80211PatternSupport {
                max_patterns: 4,
                min_pattern_len: 1,
                max_pattern_len: 64,
                max_pkt_offset: 32,
            }),
            Nl80211WowlanTriggerSupport::NetDetect(8),
            Nl80211WowlanTriggerSupport::TcpConnection(vec![
                // The kernel reports the maximum data payload length twice.
                Nl80211WowlanTcpSupport::DataPayload(64),
                Nl80211WowlanTcpSupport::DataPayload(64),
                Nl80211WowlanTcpSupport::DataPayloadSeq,
                Nl80211WowlanTcpSupport::DataPayloadToken(
                    Nl80211WowlanTcpDataTokenFeature {
                        min_len: 1,
                        max_len: 8,
                        bufsize: 64,
                    },
                ),
                Nl80211WowlanTcpSupport::DataInterval(60),
                Nl80211WowlanTcpSupport::WakePayload(32),
            ]),
        ]),
        &raw,
    );
}
