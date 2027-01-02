// SPDX-License-Identifier: MIT

// Attributes of the NL80211_CMD_NEW_WIPHY dump replies sent by Linux 7.3
// for mac80211_hwsim radios, captured on an `nlmon` interface.

use netlink_packet_core::{
    DefaultNla, Emitable, Nla, NlaBuffer, NlasIterator, Parseable,
    ParseableParametrized, NLA_F_NESTED,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    Ieee80211ElementVhtCap, Ieee80211ExtendedCapability, Ieee80211FrameType,
    Ieee80211FrameTypeMgmt, Ieee80211HtCapabilityMask, Ieee80211VhtCapInfo,
    Ieee80211VhtMcsInfo, Nl80211Attr, Nl80211Band, Nl80211BandAttr,
    Nl80211BandType, Nl80211BandTypes, Nl80211Command, Nl80211DfsState,
    Nl80211Features, Nl80211Frequency, Nl80211FrequencyAttr, Nl80211IfaceComb,
    Nl80211IfaceCombAttr, Nl80211IfaceLimit, Nl80211IfaceLimitAttr,
    Nl80211Iftype, Nl80211IftypeExtCapa, Nl80211IftypeFrameType,
    Nl80211IftypeFrameTypeAttr, Nl80211Message, Nl80211TxPowerSetting,
    Nl80211TxqStats, Nl80211WmmRule,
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
    let expected = Nl80211Attr::VhtCapabilityMask(Ieee80211ElementVhtCap::new(
        Ieee80211VhtCapInfo::Rxldpc
            | Ieee80211VhtCapInfo::ShortGi80
            | Ieee80211VhtCapInfo::ShortGi160
            | Ieee80211VhtCapInfo::TxStbc
            | Ieee80211VhtCapInfo::RxstbcMask
            | Ieee80211VhtCapInfo::SuBeamformerCapable
            | Ieee80211VhtCapInfo::SuBeamformeeCapable
            | Ieee80211VhtCapInfo::MaxAMpduLengthExponentMask
            | Ieee80211VhtCapInfo::RxAntennaPattern
            | Ieee80211VhtCapInfo::TxAntennaPattern,
        Ieee80211VhtMcsInfo {
            rx_mcs_map: 0xffff,
            rx_highest: 0,
            tx_mcs_map: 0xffff,
            tx_highest: 0,
        },
    ));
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
    let expected = Nl80211Attr::WiphyBands(vec![Nl80211Band::new(
        Nl80211BandType::Band5GHz,
        vec![Nl80211BandAttr::Freqs(vec![Nl80211Frequency::new(
            4,
            vec![
                Nl80211FrequencyAttr::Freq(5260),
                Nl80211FrequencyAttr::Offset(0),
                Nl80211FrequencyAttr::NoIr,
                Nl80211FrequencyAttr::NoIbss,
                Nl80211FrequencyAttr::Radar,
                Nl80211FrequencyAttr::DfsState(Nl80211DfsState::Usable),
                Nl80211FrequencyAttr::DfsTime(57956),
                Nl80211FrequencyAttr::DfsCacTime(60000),
                Nl80211FrequencyAttr::No320Mhz,
                Nl80211FrequencyAttr::MaxTxPower(2000),
            ],
        )])],
    )]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_WIPHY_BANDS of the split dump message that carries 5 GHz
// channel 36 of a radio in the DE regulatory domain: an indoor-only channel
// with the ETSI WMM limitations, nested per access category.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_wmm_rules() {
    let raw = vec![
        0xc8, 0x00, 0x16, 0x00, 0xc4, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x01, 0x00,
        0xbc, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x3c, 0x14, 0x00, 0x00,
        0x08, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x09, 0x00,
        0x04, 0x00, 0x0e, 0x00, 0x04, 0x00, 0x1a, 0x00, 0x08, 0x00, 0x06, 0x00,
        0xfc, 0x08, 0x00, 0x00, 0x94, 0x00, 0x12, 0x00, 0x24, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x07, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x04, 0x00, 0xd0, 0x07, 0x00, 0x00, 0x24, 0x00, 0x01, 0x00,
        0x06, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x0f, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x04, 0x00, 0xa0, 0x0f, 0x00, 0x00, 0x24, 0x00, 0x02, 0x00,
        0x06, 0x00, 0x01, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0xff, 0x03, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x04, 0x00, 0x70, 0x17, 0x00, 0x00, 0x24, 0x00, 0x03, 0x00,
        0x06, 0x00, 0x01, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0xff, 0x03, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x04, 0x00, 0x70, 0x17, 0x00, 0x00,
    ];
    let wmm_rule = |cw_min, cw_max, aifsn, txop| {
        vec![
            Nl80211WmmRule::CwMin(cw_min),
            Nl80211WmmRule::CwMax(cw_max),
            Nl80211WmmRule::Aifsn(aifsn),
            Nl80211WmmRule::Txop(txop),
        ]
    };
    let expected = Nl80211Attr::WiphyBands(vec![Nl80211Band::new(
        Nl80211BandType::Band5GHz,
        vec![Nl80211BandAttr::Freqs(vec![Nl80211Frequency::new(
            0,
            vec![
                Nl80211FrequencyAttr::Freq(5180),
                Nl80211FrequencyAttr::Offset(0),
                Nl80211FrequencyAttr::NoHt40Minus,
                Nl80211FrequencyAttr::IndoorOnly,
                Nl80211FrequencyAttr::No320Mhz,
                Nl80211FrequencyAttr::MaxTxPower(2300),
                Nl80211FrequencyAttr::Wmm(vec![
                    wmm_rule(3, 7, 2, 2000),
                    wmm_rule(7, 15, 2, 4000),
                    wmm_rule(15, 1023, 3, 6000),
                    wmm_rule(15, 1023, 7, 6000),
                ]),
            ],
        )])],
    )]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_WIPHY_BANDS of the split dump message that carries 6 GHz
// channel 1, disabled in the world regulatory domain. Only drivers with
// their own regulatory rules set a power spectral density limit, so a test
// module gave the channel of the mac80211_hwsim radio one of -1 dBm.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_psd() {
    let raw = vec![
        0x3c, 0x00, 0x16, 0x00, 0x38, 0x00, 0x03, 0x00, 0x34, 0x00, 0x01, 0x00,
        0x30, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x43, 0x17, 0x00, 0x00,
        0x08, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x1c, 0x00,
        0xff, 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x04, 0x00, 0x09, 0x00,
        0x04, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::WiphyBands(vec![Nl80211Band::new(
        Nl80211BandType::Band6GHz,
        vec![Nl80211BandAttr::Freqs(vec![Nl80211Frequency::new(
            0,
            vec![
                Nl80211FrequencyAttr::Freq(5955),
                Nl80211FrequencyAttr::Offset(0),
                Nl80211FrequencyAttr::Psd(-1),
                Nl80211FrequencyAttr::Disabled,
                Nl80211FrequencyAttr::NoHt40Minus,
                Nl80211FrequencyAttr::NoHt40Plus,
                Nl80211FrequencyAttr::MaxTxPower(0),
            ],
        )])],
    )]);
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
        Nl80211Attr::ExtCapa(ext_capa.clone()),
        Nl80211Attr::ExtCapaMask(ext_capa),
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
    let expected = Nl80211Attr::IftypeExtCapa(vec![Nl80211IftypeExtCapa::new(
        0,
        vec![
            Nl80211Attr::Iftype(Nl80211Iftype::Ap),
            Nl80211Attr::ExtCapa(ext_capa.clone()),
            Nl80211Attr::ExtCapaMask(ext_capa),
            Nl80211Attr::EmlCapability(0x81),
            Nl80211Attr::MldCapaAndOps(0x2e),
        ],
    )]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_SUPPORTED_IFTYPES and NL80211_ATTR_SOFTWARE_IFTYPES of
// mac80211_hwsim radios: each interface type is an empty attribute whose type
// is the interface type. The radio of the last capture has no software
// interface types.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_iftypes() {
    let raw_supported = vec![
        0x30, 0x00, 0x20, 0x00, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02, 0x00,
        0x04, 0x00, 0x03, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x06, 0x00,
        0x04, 0x00, 0x07, 0x00, 0x04, 0x00, 0x08, 0x00, 0x04, 0x00, 0x09, 0x00,
        0x04, 0x00, 0x0b, 0x00, 0x04, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x0d, 0x00,
    ];
    let raw_software = vec![
        0x0c, 0x00, 0x79, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x06, 0x00,
    ];
    let raw_no_software = vec![0x04, 0x00, 0x79, 0x00];
    for (raw, expected) in [
        (
            raw_supported,
            Nl80211Attr::SupportedIftypes(vec![
                Nl80211Iftype::Adhoc,
                Nl80211Iftype::Station,
                Nl80211Iftype::Ap,
                Nl80211Iftype::ApVlan,
                Nl80211Iftype::Monitor,
                Nl80211Iftype::MeshPoint,
                Nl80211Iftype::P2pClient,
                Nl80211Iftype::P2pGo,
                Nl80211Iftype::Ocb,
                Nl80211Iftype::Nan,
                Nl80211Iftype::NanData,
            ]),
        ),
        (
            raw_software,
            Nl80211Attr::SoftwareIftypes(vec![
                Nl80211Iftype::ApVlan,
                Nl80211Iftype::Monitor,
            ]),
        ),
        (raw_no_software, Nl80211Attr::SoftwareIftypes(Vec::new())),
    ] {
        assert_eq!(
            Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
            expected
        );
        let mut buf = Vec::new();
        expected.emit(&mut buf).unwrap();
        assert_eq!(buf, raw);
    }
}

// NL80211_ATTR_SUPPORTED_COMMANDS of a mac80211_hwsim radio: the kernel nests
// each command as a u32 attribute numbered from 1.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_supported_commands() {
    let raw = vec![
        0x0c, 0x01, 0x32, 0x00, 0x08, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0x0b, 0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x0f, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x05, 0x00, 0x13, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00,
        0x17, 0x00, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x1d, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x08, 0x00, 0x19, 0x00, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00,
        0x25, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x26, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x27, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00,
        0x28, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x2b, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0e, 0x00, 0x44, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0f, 0x00,
        0x37, 0x00, 0x00, 0x00, 0x08, 0x00, 0x10, 0x00, 0x39, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x3b, 0x00, 0x00, 0x00, 0x08, 0x00, 0x12, 0x00,
        0x43, 0x00, 0x00, 0x00, 0x08, 0x00, 0x13, 0x00, 0x31, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x14, 0x00, 0x41, 0x00, 0x00, 0x00, 0x08, 0x00, 0x15, 0x00,
        0x52, 0x00, 0x00, 0x00, 0x08, 0x00, 0x16, 0x00, 0x51, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x17, 0x00, 0x54, 0x00, 0x00, 0x00, 0x08, 0x00, 0x18, 0x00,
        0x57, 0x00, 0x00, 0x00, 0x08, 0x00, 0x19, 0x00, 0x55, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x1a, 0x00, 0x59, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1b, 0x00,
        0x5c, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1c, 0x00, 0x2e, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x1d, 0x00, 0x30, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1e, 0x00,
        0x66, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1f, 0x00, 0x68, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x20, 0x00, 0x79, 0x00, 0x00, 0x00, 0x08, 0x00, 0x21, 0x00,
        0x9c, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::SupportedCommands(vec![
        Nl80211Command::NewInterface,
        Nl80211Command::SetInterface,
        Nl80211Command::NewKey,
        Nl80211Command::StartAp,
        Nl80211Command::NewStation,
        Nl80211Command::NewMpath,
        Nl80211Command::SetMeshConfig,
        Nl80211Command::SetBss,
        Nl80211Command::Authenticate,
        Nl80211Command::Associate,
        Nl80211Command::Deauthenticate,
        Nl80211Command::Disassociate,
        Nl80211Command::JoinIbss,
        Nl80211Command::JoinMesh,
        Nl80211Command::RemainOnChannel,
        Nl80211Command::SetTxBitrateMask,
        Nl80211Command::Frame,
        Nl80211Command::FrameWaitCancel,
        Nl80211Command::SetWiphyNetns,
        Nl80211Command::SetChannel,
        Nl80211Command::TdlsMgmt,
        Nl80211Command::TdlsOper,
        Nl80211Command::ProbePeer,
        Nl80211Command::SetNoackMap,
        Nl80211Command::RegisterBeacons,
        Nl80211Command::StartP2PDevice,
        Nl80211Command::SetMcastRate,
        Nl80211Command::Connect,
        Nl80211Command::Disconnect,
        Nl80211Command::ChannelSwitch,
        Nl80211Command::SetQosMap,
        Nl80211Command::SetMulticastToUnicast,
        Nl80211Command::AssocMloReconf,
    ]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_FEATURE_FLAGS: the features mac80211 announces for a
// mac80211_hwsim radio.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_feature_flags() {
    let raw = vec![0x08, 0x00, 0x8f, 0x00, 0xe3, 0xdb, 0x07, 0x2b];
    let expected = Nl80211Attr::FeatureFlags(
        Nl80211Features::SkTxStatus
            | Nl80211Features::HtIbss
            | Nl80211Features::Sae
            | Nl80211Features::LowPriorityScan
            | Nl80211Features::ScanFlush
            | Nl80211Features::ApScan
            | Nl80211Features::VifTxpower
            | Nl80211Features::P2pGoCtwin
            | Nl80211Features::P2pGoOppps
            | Nl80211Features::AdvertiseChanLimits
            | Nl80211Features::FullApClientState
            | Nl80211Features::UserspaceMpm
            | Nl80211Features::ActiveMonitor
            | Nl80211Features::ApModeChanWidthChange
            | Nl80211Features::StaticSmps
            | Nl80211Features::DynamicSmps
            | Nl80211Features::MacOnCreate
            | Nl80211Features::ScanRandomMacAddr,
    );
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_INTERFACE_COMBINATIONS: the single interface combination of a
// mac80211_hwsim radio. Up to 2050 interfaces share one channel: at most one
// IBSS, 2048 stations, APs, mesh points or P2P clients and GOs, and one P2P
// device. The kernel numbers combinations and limits from 1.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_interface_combinations() {
    let raw = vec![
        0x78, 0x00, 0x78, 0x00, 0x74, 0x00, 0x01, 0x00, 0x50, 0x00, 0x01, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x04, 0x00, 0x01, 0x00, 0x24, 0x00, 0x02, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x00, 0x18, 0x00, 0x02, 0x00,
        0x04, 0x00, 0x02, 0x00, 0x04, 0x00, 0x03, 0x00, 0x04, 0x00, 0x07, 0x00,
        0x04, 0x00, 0x08, 0x00, 0x04, 0x00, 0x09, 0x00, 0x14, 0x00, 0x03, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        0x04, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x02, 0x08, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0xef, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let limit = |index: u16, max: u32, iftypes: Vec<Nl80211Iftype>| {
        Nl80211IfaceLimit::new(
            index,
            vec![
                Nl80211IfaceLimitAttr::Max(max),
                Nl80211IfaceLimitAttr::Iftypes(iftypes),
            ],
        )
    };
    let expected =
        Nl80211Attr::InterfaceCombinations(vec![Nl80211IfaceComb::new(
            1,
            vec![
                Nl80211IfaceCombAttr::Limits(vec![
                    limit(1, 1, vec![Nl80211Iftype::Adhoc]),
                    limit(
                        2,
                        2048,
                        vec![
                            Nl80211Iftype::Station,
                            Nl80211Iftype::Ap,
                            Nl80211Iftype::MeshPoint,
                            Nl80211Iftype::P2pClient,
                            Nl80211Iftype::P2pGo,
                        ],
                    ),
                    limit(3, 1, vec![Nl80211Iftype::P2pDevice]),
                ]),
                Nl80211IfaceCombAttr::NumChannels(1),
                Nl80211IfaceCombAttr::Maxnum(2050),
                Nl80211IfaceCombAttr::RadarDetectWidths(0xef),
                Nl80211IfaceCombAttr::RadarDetectRegions(0),
            ],
        )]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_frame_types_preserve_interleaved_unknown_attributes() {
    let frame = Ieee80211FrameType::Management(Ieee80211FrameTypeMgmt::Auth);
    let mut entry =
        Nl80211IftypeFrameType::new(Nl80211Iftype::Ap, vec![frame, frame]);
    let mut nested = Vec::new();
    frame.emit(&mut nested).unwrap();
    entry.attributes.insert(
        1,
        Nl80211IftypeFrameTypeAttr::Other(DefaultNla::new(
            0x1234 | NLA_F_NESTED,
            nested,
        )),
    );
    for attr in [
        Nl80211Attr::RxFrameTypes(vec![entry.clone()]),
        Nl80211Attr::TxFrameTypes(vec![entry]),
    ] {
        let mut buf = Vec::new();
        attr.emit(&mut buf).unwrap();
        let parsed =
            Nl80211Attr::parse(&NlaBuffer::new(&buf).unwrap()).unwrap();
        assert_eq!(parsed, attr);
        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, buf);
    }
}

// NL80211_ATTR_RX_FRAME_TYPES: the management frame subtypes userspace may
// register to receive on each interface type, which mac80211 takes from
// `ieee80211_default_mgmt_stypes`. The kernel nests an entry for every
// interface type it defines, including those without any subtype.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_rx_frame_types() {
    let raw = vec![
        0x78, 0x01, 0x64, 0x00, 0x04, 0x00, 0x00, 0x00, 0x24, 0x00, 0x01, 0x00,
        0x06, 0x00, 0x65, 0x00, 0x40, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0xb0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xc0, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x02, 0x00,
        0x06, 0x00, 0x65, 0x00, 0x40, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0xb0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x3c, 0x00, 0x03, 0x00, 0x06, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0x20, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xa0, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0xc0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x3c, 0x00, 0x04, 0x00, 0x06, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0x20, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xa0, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0xc0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x05, 0x00, 0x04, 0x00, 0x06, 0x00, 0x1c, 0x00, 0x07, 0x00,
        0x06, 0x00, 0x65, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0xc0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x08, 0x00, 0x06, 0x00, 0x65, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x09, 0x00,
        0x06, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0x20, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0xb0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xc0, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x0a, 0x00,
        0x06, 0x00, 0x65, 0x00, 0x40, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00,
        0xb0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x0b, 0x00, 0x14, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x65, 0x00,
        0xb0, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0d, 0x00, 0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x0e, 0x00,
    ];
    use Ieee80211FrameTypeMgmt::{
        Action, AssocReq, Auth, Deauth, Disassoc, ProbeReq, ReassocReq,
    };
    let entry = |iftype: Nl80211Iftype, subtypes: &[Ieee80211FrameTypeMgmt]| {
        Nl80211IftypeFrameType::new(
            iftype,
            subtypes
                .iter()
                .map(|s| Ieee80211FrameType::Management(*s))
                .collect(),
        )
    };
    let ap = [
        AssocReq, ReassocReq, ProbeReq, Disassoc, Auth, Deauth, Action,
    ];
    let expected = Nl80211Attr::RxFrameTypes(vec![
        entry(Nl80211Iftype::Unspecified, &[]),
        entry(Nl80211Iftype::Adhoc, &[ProbeReq, Auth, Deauth, Action]),
        entry(Nl80211Iftype::Station, &[ProbeReq, Auth, Action]),
        entry(Nl80211Iftype::Ap, &ap),
        entry(Nl80211Iftype::ApVlan, &ap),
        entry(Nl80211Iftype::Wds, &[]),
        entry(Nl80211Iftype::Monitor, &[]),
        entry(Nl80211Iftype::MeshPoint, &[Auth, Deauth, Action]),
        entry(Nl80211Iftype::P2pClient, &[ProbeReq, Action]),
        entry(Nl80211Iftype::P2pGo, &ap),
        entry(Nl80211Iftype::P2pDevice, &[ProbeReq, Auth, Action]),
        entry(Nl80211Iftype::Ocb, &[]),
        entry(Nl80211Iftype::Nan, &[Auth, Action]),
        entry(Nl80211Iftype::NanData, &[Action]),
        entry(Nl80211Iftype::Pd, &[]),
    ]);
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// A part of the split NL80211_CMD_NEW_WIPHY dump of a mac80211_hwsim radio
// holding the statistics and the limits of the mac80211 transmit queues.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_wiphy_txq() {
    let raw = vec![
        0x03, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x2f, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x02, 0x00, 0x70, 0x68, 0x79, 0x34, 0x37, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x2e, 0x00, 0x5f, 0x00, 0x00, 0x00, 0x08, 0x00, 0xef, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x34, 0x00, 0x09, 0x01, 0x08, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x10, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x01,
        0x00, 0x20, 0x00, 0x00, 0x08, 0x00, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x00, 0x0c, 0x01, 0x2c, 0x01, 0x00, 0x00,
    ];
    let expected = Nl80211Message {
        cmd: Nl80211Command::NewWiphy,
        attributes: vec![
            Nl80211Attr::Wiphy(47),
            Nl80211Attr::WiphyName("phy47".to_string()),
            Nl80211Attr::Generation(95),
            Nl80211Attr::Bands(Nl80211BandTypes::empty()),
            Nl80211Attr::TxqStats(vec![
                Nl80211TxqStats::BacklogBytes(0),
                Nl80211TxqStats::BacklogPackets(0),
                Nl80211TxqStats::Overlimit(0),
                Nl80211TxqStats::Overmemory(0),
                Nl80211TxqStats::Collisions(0),
                Nl80211TxqStats::MaxFlows(4096),
            ]),
            Nl80211Attr::TxqLimit(8192),
            Nl80211Attr::TxqMemoryLimit(16 << 20),
            Nl80211Attr::TxqQuantum(300),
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

#[test]
fn test_negative_wiphy_tx_power_level() {
    let attr = Nl80211Attr::WiphyTxPowerLevel(-500);
    let mut buf = Vec::new();
    attr.emit(&mut buf).unwrap();
    let nla = NlaBuffer::new(&buf).unwrap();
    assert_eq!(nla.value(), (-500i32).to_ne_bytes());
    assert_eq!(Nl80211Attr::parse(&nla).unwrap(), attr);
}

// NL80211_ATTR_WIPHY_TX_POWER_SETTING: the kernel expects a u32
// `enum nl80211_tx_power_setting`. `iw dev wlan0 set txpower fixed 2000`
// sends NL80211_TX_POWER_FIXED (2) together with
// NL80211_ATTR_WIPHY_TX_POWER_LEVEL.
#[test]
fn test_wiphy_tx_power_setting() {
    let raw = vec![0x08, 0x00, 0x61, 0x00, 0x02, 0x00, 0x00, 0x00];
    let expected =
        Nl80211Attr::WiphyTxPowerSetting(Nl80211TxPowerSetting::Fixed);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
