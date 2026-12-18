// SPDX-License-Identifier: MIT

// Attributes of the NL80211_CMD_NEW_WIPHY dump replies sent by Linux 7.3
// for mac80211_hwsim radios, captured on an `nlmon` interface.

use netlink_packet_core::{Emitable, Nla, NlaBuffer, NlasIterator, Parseable};

use crate::{
    Ieee80211ElementVhtCap, Ieee80211ExtendedCapability,
    Ieee80211HtCapabilityMask, Ieee80211VhtCapInfo, Ieee80211VhtMcsInfo,
    Nl80211Attr, Nl80211Band, Nl80211BandInfo, Nl80211BandType,
    Nl80211BandTypes, Nl80211DfsState, Nl80211Frequency, Nl80211FrequencyInfo,
    Nl80211IfTypeExtCapa, Nl80211InterfaceType,
};

// NL80211_ATTR_MAC_ADDRS of hwsim radio 0: the kernel nests the three
// addresses of the radio as attribute types 1, 2 and 3.
#[test]
fn test_captured_wiphy_mac_addrs() {
    let raw = vec![
        0x28, 0x00, 0xa6, 0x80, 0x0a, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x02, 0x00, 0x42, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x03, 0x00, 0x52, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::MacAddrs(vec![
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
        [0x42, 0x00, 0x00, 0x00, 0x00, 0x00],
        [0x52, 0x00, 0x00, 0x00, 0x00, 0x00],
    ]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);

    // Keep only the first entry of the capture and shorten it to four
    // bytes. The nested list stays well formed, but the entry is not a MAC
    // address, so parsing must fail instead of panicking.
    let mut malformed = raw[..12].to_vec();
    malformed[0] = 12;
    malformed[4] = 8;
    assert!(Nl80211Attr::parse(&NlaBuffer::new(&malformed).unwrap()).is_err());
}

// NL80211_ATTR_HT_CAPABILITY_MASK: the HT capabilities that mac80211 lets
// userspace override, `mac80211_ht_capa_mod_mask` in the kernel, followed by
// its two octets of attribute padding.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_ht_capability_mask() {
    let raw = vec![
        0x1e, 0x00, 0x94, 0x00, 0xe3, 0x4b, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::HtCapabilityMask(Ieee80211HtCapabilityMask([
        0xe3, 0x4b, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]));
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);

    // Like the kernel, refuse a mask shorter than the 26 octets of the HT
    // Capabilities element body instead of padding it with zeros.
    let mut short = raw[..29].to_vec();
    short[0] = 29;
    assert!(Nl80211Attr::parse(&NlaBuffer::new(&short).unwrap()).is_err());
}

// NL80211_ATTR_VHT_CAPABILITY_MASK: the VHT capabilities that mac80211 lets
// userspace override, `mac80211_vht_capa_mod_mask` in the kernel.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_vht_capability_mask() {
    let raw = vec![
        0x10, 0x00, 0xb0, 0x00, 0xf0, 0x1f, 0x80, 0x33, 0xff, 0xff, 0x00, 0x00,
        0xff, 0xff, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::VhtCapMask(Ieee80211ElementVhtCap {
        caps: Ieee80211VhtCapInfo::Rxldpc
            | Ieee80211VhtCapInfo::ShortGi80
            | Ieee80211VhtCapInfo::ShortGi160
            | Ieee80211VhtCapInfo::TxStbc
            | Ieee80211VhtCapInfo::RxstbcMask
            | Ieee80211VhtCapInfo::SuBeamformerCapable
            | Ieee80211VhtCapInfo::SuBeamformeeCapable
            | Ieee80211VhtCapInfo::MaxAMpduLengthExponentMask
            | Ieee80211VhtCapInfo::RxAntennaPattern
            | Ieee80211VhtCapInfo::TxAntennaPattern,
        mcs_nss_set: Ieee80211VhtMcsInfo {
            rx_mcs_map: 0xffff,
            rx_highest: 0,
            tx_mcs_map: 0xffff,
            tx_highest: 0,
        },
    });
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_WIPHY_BANDS of the split dump message that carries 5 GHz
// channel 52 of a radio in the world regulatory domain: a radar channel,
// usable only after a channel availability check of 60 seconds.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_dfs_channel() {
    let raw = vec![
        0x50, 0x00, 0x16, 0x00, 0x4c, 0x00, 0x01, 0x00, 0x48, 0x00, 0x01, 0x00,
        0x44, 0x00, 0x04, 0x00, 0x08, 0x00, 0x01, 0x00, 0x8c, 0x14, 0x00, 0x00,
        0x08, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x03, 0x00,
        0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x05, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00, 0x64, 0xe2, 0x00, 0x00,
        0x08, 0x00, 0x0d, 0x00, 0x60, 0xea, 0x00, 0x00, 0x04, 0x00, 0x1a, 0x00,
        0x08, 0x00, 0x06, 0x00, 0xd0, 0x07, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::WiphyBands(vec![Nl80211Band {
        kind: Nl80211BandType::Band5GHz,
        info: vec![Nl80211BandInfo::Freqs(vec![Nl80211Frequency {
            index: 4,
            info: vec![
                Nl80211FrequencyInfo::Freq(5260),
                Nl80211FrequencyInfo::Offset(0),
                Nl80211FrequencyInfo::NoIr,
                Nl80211FrequencyInfo::NoIbss,
                Nl80211FrequencyInfo::Radar,
                Nl80211FrequencyInfo::DfsState(Nl80211DfsState::Usable),
                Nl80211FrequencyInfo::DfsTime(57956),
                Nl80211FrequencyInfo::DfsCacTime(60000),
                Nl80211FrequencyInfo::No320Mhz,
                Nl80211FrequencyInfo::MaxTxPower(2000),
            ],
        }])],
    }]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_BANDS of a mac80211_hwsim radio created with NAN device
// support: the bands NAN may operate on.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_nan_bands() {
    let raw = vec![0x08, 0x00, 0xef, 0x00, 0x03, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::Bands(
        Nl80211BandTypes::Band2GHz | Nl80211BandTypes::Band5GHz,
    );
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_EXT_CAPA and NL80211_ATTR_EXT_CAPA_MASK: the Extended
// Capabilities field mac80211 announces for the radio, with the Extended
// Channel Switching, Multiple BSSID and Operating Mode Notification bits set,
// and the bits of it that userspace may change.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_ext_capa() {
    let raw = vec![
        0x0c, 0x00, 0xa9, 0x00, 0x04, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x40,
        0x0c, 0x00, 0xaa, 0x00, 0x04, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x40,
    ];
    let ext_capa = Ieee80211ExtendedCapability(vec![
        0x04, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x40,
    ]);
    let expected = vec![
        Nl80211Attr::ExtCap(ext_capa.clone()),
        Nl80211Attr::ExtCapMask(ext_capa),
    ];
    let attrs: Vec<Nl80211Attr> = NlasIterator::new(&raw)
        .unwrap()
        .map(|nla| Nl80211Attr::parse(&nla).unwrap())
        .collect();
    assert_eq!(attrs, expected);
    let mut buf = Vec::new();
    expected.as_slice().emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_IFTYPE_EXT_CAPA of a mac80211_hwsim radio with MLO support:
// the Extended Capabilities, EML Capabilities and MLD Capabilities and
// Operations of its AP interfaces, nested at index 0.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_iftype_ext_capa() {
    let raw = vec![
        0x40, 0x00, 0xe6, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x0e, 0x00, 0xa9, 0x00, 0x04, 0x00, 0x40, 0x00,
        0x00, 0x00, 0x00, 0xc0, 0x01, 0x40, 0x00, 0x00, 0x0e, 0x00, 0xaa, 0x00,
        0x04, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x01, 0x40, 0x00, 0x00,
        0x06, 0x00, 0x3d, 0x01, 0x81, 0x00, 0x00, 0x00, 0x06, 0x00, 0x3e, 0x01,
        0x2e, 0x00, 0x00, 0x00,
    ];
    let ext_capa = Ieee80211ExtendedCapability(vec![
        0x04, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x01, 0x40,
    ]);
    let expected = Nl80211Attr::IfTypeExtCap(vec![Nl80211IfTypeExtCapa {
        index: 0,
        attributes: vec![
            Nl80211Attr::IfType(Nl80211InterfaceType::Ap),
            Nl80211Attr::ExtCap(ext_capa.clone()),
            Nl80211Attr::ExtCapMask(ext_capa),
            Nl80211Attr::EmlCapability(0x81),
            Nl80211Attr::MldCapaAndOps(0x2e),
        ],
    }]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
