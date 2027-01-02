// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DefaultNla, Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211CqmAttr, Nl80211CqmRssiThresholdEvent,
    Nl80211Message,
};

fn assert_roundtrip(expected: Nl80211Attr, raw: Vec<u8>) {
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_CQM (94), a nested attribute holding
// NL80211_ATTR_CQM_RSSI_THOLD (1, s32) and NL80211_ATTR_CQM_RSSI_HYST
// (2, u32).
#[test]
fn test_cqm_threshold_roundtrip() {
    // Outer attribute: 4-byte header + 16-byte payload (two 8-byte
    // sub-attributes: RSSI_THOLD=-70 (0xffffffba), RSSI_HYST=5).
    let raw = vec![
        0x14, 0x00, 0x5e, 0x80, 0x08, 0x00, 0x01, 0x00, 0xba, 0xff, 0xff, 0xff,
        0x08, 0x00, 0x02, 0x00, 0x05, 0x00, 0x00, 0x00,
    ];
    assert_roundtrip(
        Nl80211Attr::Cqm(vec![
            Nl80211CqmAttr::RssiThold(-70),
            Nl80211CqmAttr::RssiHyst(5),
        ]),
        raw,
    );
}

#[test]
fn test_cqm_threshold_lists() {
    for thresholds in [vec![], vec![0], vec![-85, -70, -55]] {
        let mut buf = Vec::new();
        Nl80211CqmAttr::RssiTholdList(thresholds.clone())
            .emit(&mut buf)
            .unwrap();
        let nla = NlaBuffer::new(&buf).unwrap();
        assert_eq!(nla.kind(), Nl80211CqmAttr::RssiThold(0).kind());
        assert_eq!(
            nla.value(),
            thresholds
                .iter()
                .flat_map(|v| v.to_ne_bytes())
                .collect::<Vec<_>>()
        );
        let expected = if thresholds.len() == 1 {
            Nl80211CqmAttr::RssiThold(thresholds[0])
        } else {
            Nl80211CqmAttr::RssiTholdList(thresholds)
        };
        assert_eq!(Nl80211CqmAttr::parse(&nla).unwrap(), expected);
    }
}

#[test]
fn test_cqm_rejects_partial_thresholds() {
    for len in [3, 5] {
        let mut buf = Vec::new();
        DefaultNla::new(Nl80211CqmAttr::RssiThold(0).kind(), vec![0; len])
            .emit(&mut buf)
            .unwrap();
        assert!(Nl80211CqmAttr::parse(&NlaBuffer::new(&buf).unwrap()).is_err());
    }
}

// `NL80211_CMD_NOTIFY_CQM` event sent by the kernel after
// `iw dev <sta> cqm rssi -50 2` armed the monitor: the -30 dBm signal is
// above the threshold. Captured on an `nlmon` interface while hostapd 2.12
// and wpa_supplicant 2.12 ran on mac80211_hwsim radios of Linux 7.3.
#[test]
fn test_captured_notify_cqm_event() {
    let raw = vec![
        0x40, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x14, 0x00, 0x5e, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00,
        0xe2, 0xff, 0xff, 0xff,
    ];
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let message = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    assert_eq!(
        Nl80211Message {
            cmd: Nl80211Command::NotifyCqm,
            attributes: vec![
                Nl80211Attr::Wiphy(4),
                Nl80211Attr::IfIndex(43),
                Nl80211Attr::Cqm(vec![
                    Nl80211CqmAttr::RssiThresholdEvent(
                        Nl80211CqmRssiThresholdEvent::High,
                    ),
                    Nl80211CqmAttr::RssiLevel(-30),
                ]),
            ],
        },
        message
    );

    // The kernel nests NL80211_ATTR_CQM without NLA_F_NESTED, while
    // emission sets the flag, which NL80211_CMD_SET_CQM accepts as well.
    let mut buf = Vec::new();
    message.emit(&mut buf).unwrap();
    let mut nested = raw[4..].to_vec();
    nested[19] |= 0x80;
    assert_eq!(buf, nested);
}
