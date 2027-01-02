// SPDX-License-Identifier: MIT

// Station information the kernel reports in NL80211_CMD_NEW_STATION and
// NL80211_CMD_DEL_STATION events, captured on an `nlmon` interface while
// hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of
// Linux 7.3.

use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, NlasIterator, Parseable, ParseableParametrized,
    NLA_F_NESTED,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    Nl80211Attr, Nl80211ChainSignal, Nl80211Command, Nl80211EhtRuAllocation,
    Nl80211HeRuAllocation, Nl80211MeshPowerMode, Nl80211Message,
    Nl80211PeerLinkState, Nl80211RateInfo, Nl80211StaBssParam,
    Nl80211StaFlagUpdate, Nl80211StaFlags, Nl80211StaInfo, Nl80211TidStats,
    Nl80211TidStatsEntry, Nl80211TxqStats,
};

#[test]
fn test_rate_widths_and_ru_allocations_roundtrip() {
    for rate in [
        Nl80211RateInfo::MhzWidth1,
        Nl80211RateInfo::MhzWidth320,
        Nl80211RateInfo::HeRuAlloc(Nl80211HeRuAllocation::Tone996),
        Nl80211RateInfo::EhtRuAlloc(Nl80211EhtRuAllocation::Tone996),
        Nl80211RateInfo::HeRuAlloc(Nl80211HeRuAllocation::Other(u8::MAX)),
        Nl80211RateInfo::EhtRuAlloc(Nl80211EhtRuAllocation::Other(u8::MAX)),
    ] {
        let mut buf = Vec::new();
        rate.emit(&mut buf).unwrap();
        let nla = NlaBuffer::new(&buf).unwrap();
        assert_eq!(Nl80211RateInfo::parse(&nla).unwrap(), rate);
    }
}

// The NL80211_CMD_NEW_STATION event mac80211 sends when it adds a station:
// the kernel nests the empty NL80211_ATTR_STA_INFO with NLA_F_NESTED.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_new_station_event() {
    let raw = vec![
        0x13, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x68, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x2e, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x15, 0x80,
    ];
    let expected = Nl80211Message {
        cmd: Nl80211Command::NewStation,
        attributes: vec![
            Nl80211Attr::IfIndex(104),
            Nl80211Attr::Wdev(0x2c_0000_0001),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x00]),
            Nl80211Attr::Generation(1),
            Nl80211Attr::StaInfo(vec![]),
        ],
    };
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    assert_eq!(
        Nl80211Message::parse_with_param(&raw[4..], header).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw[4..]);
}

// The NL80211_STA_INFO_* attributes preceding NL80211_STA_INFO_TID_STATS in
// the NL80211_CMD_DEL_STATION event of the station interface after
// `wpa_cli disconnect`: the station information of the AP it was associated
// with. The kernel nests NL80211_STA_INFO_BSS_PARAM with NLA_F_NESTED, but
// not the bitrates.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_del_station_sta_info() {
    let raw = vec![
        0x08, 0x00, 0x10, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x16, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x2a, 0x00, 0x4d, 0xfc, 0x9b, 0x5b,
        0xaa, 0xdc, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x4f, 0x6e, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x99, 0x05, 0x00, 0x00, 0x0c, 0x00, 0x17, 0x00,
        0x4f, 0x6e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x18, 0x00,
        0x99, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x20, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x27, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00,
        0xe2, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0d, 0x00, 0xe2, 0x00, 0x00, 0x00,
        0x1c, 0x00, 0x08, 0x00, 0x08, 0x00, 0x05, 0x00, 0x82, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x01, 0x00, 0x82, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x14, 0x00, 0x0e, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x0a, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0xed, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0x11, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1b, 0x00,
        0xd1, 0x26, 0x00, 0x00, 0x08, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x18, 0x00, 0x0f, 0x80, 0x04, 0x00, 0x03, 0x00, 0x05, 0x00, 0x04, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x64, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x11, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x1d, 0x00, 0x6f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x1e, 0x00, 0xe2, 0x00, 0x00, 0x00,
    ];
    let expected = vec![
        Nl80211StaInfo::ConnectedTime(11),
        Nl80211StaInfo::InactiveTime(22),
        Nl80211StaInfo::AssociationAtBoottime(242_624_239_500_365),
        Nl80211StaInfo::RxBytes(28239),
        Nl80211StaInfo::TxBytes(1433),
        Nl80211StaInfo::RxBytes64(28239),
        Nl80211StaInfo::TxBytes64(1433),
        Nl80211StaInfo::RxDuration(0),
        Nl80211StaInfo::TxDuration(0),
        Nl80211StaInfo::Signal(-30),
        Nl80211StaInfo::SignalAvg(-30),
        Nl80211StaInfo::TxBitrate(vec![
            Nl80211RateInfo::Bitrate32(130),
            Nl80211RateInfo::Bitrate(130),
            Nl80211RateInfo::Mcs(8),
        ]),
        Nl80211StaInfo::RxBitrate(vec![
            Nl80211RateInfo::Bitrate32(10),
            Nl80211RateInfo::Bitrate(10),
        ]),
        Nl80211StaInfo::RxPackets(237),
        Nl80211StaInfo::TxPackets(17),
        Nl80211StaInfo::TxRetries(0),
        Nl80211StaInfo::TxFailed(0),
        Nl80211StaInfo::ExpectedThroughput(9937),
        Nl80211StaInfo::BeaconLoss(0),
        Nl80211StaInfo::BssParam(vec![
            Nl80211StaBssParam::ShortSlotTime,
            Nl80211StaBssParam::DtimPeriod(2),
            Nl80211StaBssParam::BeaconInterval(100),
        ]),
        Nl80211StaInfo::StaFlags(Nl80211StaFlagUpdate {
            mask: Nl80211StaFlags::Authorized
                | Nl80211StaFlags::ShortPreamble
                | Nl80211StaFlags::Wme
                | Nl80211StaFlags::Mfp
                | Nl80211StaFlags::Authenticated
                | Nl80211StaFlags::TdlsPeer
                | Nl80211StaFlags::Associated,
            set: Nl80211StaFlags::Wme,
        }),
        Nl80211StaInfo::RxDropMisc(0),
        Nl80211StaInfo::BeaconRx(111),
        Nl80211StaInfo::BeaconSignalAvg(-30),
    ];
    let nlas: Vec<Nl80211StaInfo> = NlasIterator::new(&raw)
        .unwrap()
        .map(|nla| Nl80211StaInfo::parse(&nla).unwrap())
        .collect();
    assert_eq!(nlas, expected);
    let mut buf = Vec::new();
    expected.as_slice().emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// The mesh peer link attributes in the NL80211_STA_INFO_* of a mesh station,
// from an NL80211_CMD_GET_STATION dump of a mesh point interface with an
// established peer (wpa_supplicant 2.12 on mac80211_hwsim radios of Linux
// 7.3, through wmediumd), captured on an `nlmon` interface. The kernel puts
// NL80211_STA_INFO_AIRTIME_LINK_METRIC as a u32.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_mesh_station_sta_info() {
    let raw = vec![
        0x06, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x29, 0x00, 0xb7, 0x00, 0x00, 0x00, 0x08, 0x00, 0x14, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x15, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x16, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x26, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected = vec![
        Nl80211StaInfo::Llid(0),
        Nl80211StaInfo::Plid(0),
        Nl80211StaInfo::PeerLinkState(Nl80211PeerLinkState::Established),
        Nl80211StaInfo::AirtimeLinkMetric(183),
        Nl80211StaInfo::LocalPowerMode(Nl80211MeshPowerMode::Active),
        Nl80211StaInfo::PeerPowerMode(Nl80211MeshPowerMode::Active),
        Nl80211StaInfo::NonPeerPowerMode(Nl80211MeshPowerMode::Active),
        Nl80211StaInfo::ConnectedToGate(false),
        Nl80211StaInfo::ConnectedToAuthServer(false),
    ];
    let nlas: Vec<Nl80211StaInfo> = NlasIterator::new(&raw)
        .unwrap()
        .map(|nla| Nl80211StaInfo::parse(&nla).unwrap())
        .collect();
    assert_eq!(nlas, expected);
    let mut buf = Vec::new();
    expected.as_slice().emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// The statistics of TID 0 in the NL80211_STA_INFO_TID_STATS of the same
// event. The kernel nests the statistics of each TID in an attribute of type
// TID + 1 with NLA_F_NESTED, but not their NL80211_TID_STATS_TXQ_STATS.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_del_station_tid_stats() {
    let raw = vec![
        0x80, 0x00, 0x01, 0x80, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x4c, 0x00, 0x06, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x07, 0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xd6, 0x02, 0x00, 0x00,
        0x08, 0x00, 0x0a, 0x00, 0x07, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211TidStatsEntry::new(
        0,
        vec![
            Nl80211TidStats::RxMsdu(0),
            Nl80211TidStats::TxMsdu(7),
            Nl80211TidStats::TxMsduRetries(0),
            Nl80211TidStats::TxMsduFailed(0),
            Nl80211TidStats::TxqStats(vec![
                Nl80211TxqStats::BacklogBytes(0),
                Nl80211TxqStats::BacklogPackets(0),
                Nl80211TxqStats::Flows(7),
                Nl80211TxqStats::Drops(0),
                Nl80211TxqStats::EcnMarks(0),
                Nl80211TxqStats::Overlimit(0),
                Nl80211TxqStats::Collisions(0),
                Nl80211TxqStats::TxBytes(726),
                Nl80211TxqStats::TxPackets(7),
            ]),
        ],
    );
    assert_eq!(
        Nl80211TidStatsEntry::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// The statistics of TID 16, which the kernel uses for non-QoS frames, in the
// same NL80211_STA_INFO_TID_STATS. The kernel nests
// NL80211_STA_INFO_TID_STATS itself with NLA_F_NESTED too.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_del_station_non_qos_tid_stats() {
    let raw = vec![
        0x34, 0x00, 0x11, 0x80, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211TidStatsEntry::new(
        16,
        vec![
            Nl80211TidStats::RxMsdu(1),
            Nl80211TidStats::TxMsdu(8),
            Nl80211TidStats::TxMsduRetries(0),
            Nl80211TidStats::TxMsduFailed(0),
        ],
    );
    assert_eq!(
        Nl80211TidStatsEntry::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);

    let tid_stats = Nl80211StaInfo::TidStats(vec![expected]);
    let mut buf = Vec::new();
    tid_stats.emit(&mut buf).unwrap();
    let nla = NlaBuffer::new(&buf).unwrap();
    assert_eq!(nla.kind(), 31 | NLA_F_NESTED);
    assert_eq!(nla.value(), &raw[..]);
    assert_eq!(Nl80211StaInfo::parse(&nla).unwrap(), tid_stats);
}

// NL80211_CMD_NEW_STATION events with NL80211_STA_INFO_CHAIN_SIGNAL and
// NL80211_STA_INFO_CHAIN_SIGNAL_AVG. mac80211_hwsim reports no per-chain
// signal, so a test module called cfg80211_new_sta() for a hwsim interface
// to send them. The kernel reports each antenna chain in an attribute of the
// chain number, and nests them without NLA_F_NESTED.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_new_station_chain_signal() {
    let raw = vec![
        0x13, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x71, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x2e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x15, 0x80,
        0x14, 0x00, 0x19, 0x00, 0x05, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x01, 0x00, 0xcc, 0x00, 0x00, 0x00, 0x14, 0x00, 0x1a, 0x00,
        0x05, 0x00, 0x00, 0x00, 0xcf, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00,
        0xcb, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Message {
        cmd: Nl80211Command::NewStation,
        attributes: vec![
            Nl80211Attr::IfIndex(113),
            Nl80211Attr::Wdev(0x32_0000_0001),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x0a, 0x00]),
            Nl80211Attr::Generation(0),
            Nl80211Attr::StaInfo(vec![
                Nl80211StaInfo::ChainSignal(vec![
                    Nl80211ChainSignal {
                        chain: 0,
                        signal: -48,
                    },
                    Nl80211ChainSignal {
                        chain: 1,
                        signal: -52,
                    },
                ]),
                Nl80211StaInfo::ChainSignalAvg(vec![
                    Nl80211ChainSignal {
                        chain: 0,
                        signal: -49,
                    },
                    Nl80211ChainSignal {
                        chain: 1,
                        signal: -53,
                    },
                ]),
            ]),
        ],
    };
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    assert_eq!(
        Nl80211Message::parse_with_param(&raw[4..], header).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw[4..]);
}

// The NL80211_ATTR_STA_INFO of the event for a station heard on antenna chain
// 1 only: the kernel skips chain 0.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_new_station_sparse_chain_signal() {
    let raw = vec![
        0x1c, 0x00, 0x15, 0x80, 0x0c, 0x00, 0x19, 0x00, 0x05, 0x00, 0x01, 0x00,
        0xc3, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x1a, 0x00, 0x05, 0x00, 0x01, 0x00,
        0xc4, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::StaInfo(vec![
        Nl80211StaInfo::ChainSignal(vec![Nl80211ChainSignal {
            chain: 1,
            signal: -61,
        }]),
        Nl80211StaInfo::ChainSignalAvg(vec![Nl80211ChainSignal {
            chain: 1,
            signal: -60,
        }]),
    ]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
