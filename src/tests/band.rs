// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    Ieee80211EhtMacCapInfo, Ieee80211EhtMcsNssSupp, Ieee80211EhtMcsNssSuppBw,
    Ieee80211EhtMcsNssSuppMoreThan20Mhz, Ieee80211EhtPhyCapInfo,
    Ieee80211EhtPpeThres, Ieee80211He6GhzCapa, Ieee80211HeMacCapInfo,
    Ieee80211HePhyCapInfo, Ieee80211HePpeThreshold, Ieee80211OperatingClass,
    Nl80211BandIftypeAttr, Nl80211BandIftypeData, Nl80211BandInfo,
    Nl80211InterfaceType,
};

#[test]
fn interface_type_values_match_kernel() {
    assert_eq!(13, u32::from(Nl80211InterfaceType::NanData));
    assert_eq!(14, u32::from(Nl80211InterfaceType::Pd));
    assert_eq!(
        Nl80211InterfaceType::NanData,
        Nl80211InterfaceType::from(13)
    );
    assert_eq!(Nl80211InterfaceType::Pd, Nl80211InterfaceType::from(14));
}

#[test]
fn nested_interface_type_is_a_zero_length_flag() {
    let mut raw = Vec::new();
    Nl80211InterfaceType::Station.emit(&mut raw).unwrap();

    assert_eq!(4, raw.len());
    assert_eq!(
        u16::from_ne_bytes([raw[2], raw[3]]),
        u32::from(Nl80211InterfaceType::Station) as u16
    );
}

// Captured NL80211_BAND_ATTR_IFTYPE_DATA for the 5 GHz band of an Intel AX
// card from https://github.com/rust-netlink/wl-nl80211/issues/112.
#[cfg(not(target_endian = "big"))]
#[test]
fn parse_band_iftype_data_array() {
    let raw = hex::decode(concat!(
        "c8000900680001000c00010004000200040008000a0002000178208ac0ab0000",
        "0f0003000c3f0e09fd098c160ff0010010000400fafffafffafffaffffffffff",
        "1d000500611cc771000000000000000000000000000000000000000000000000",
        "0c000700dd060017350801005c0002000c00010004000300040009000a000200",
        "0170000a000000000f0003000c200e090009800401c0000010000400fafffaff",
        "fafffaffffffffff1d000500611cc77100000000000000000000000000000000",
        "0000000000000000",
    ))
    .unwrap();

    let parsed =
        Nl80211BandInfo::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    let Nl80211BandInfo::IftypeData(entries) = &parsed else {
        panic!("expected NL80211_BAND_ATTR_IFTYPE_DATA, got {parsed:?}");
    };

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].index, 1);
    assert_eq!(entries[1].index, 2);
    assert_eq!(entries[0].attributes.len(), 6);
    assert_eq!(entries[1].attributes.len(), 5);
    assert_eq!(
        entries[0].attributes[0],
        Nl80211BandIftypeAttr::IfTypes(vec![
            Nl80211InterfaceType::Station,
            Nl80211InterfaceType::P2pClient,
        ])
    );
    assert_eq!(
        entries[1].attributes[0],
        Nl80211BandIftypeAttr::IfTypes(vec![
            Nl80211InterfaceType::Ap,
            Nl80211InterfaceType::P2pGo,
        ])
    );
    assert!(matches!(
        entries[0].attributes[1],
        Nl80211BandIftypeAttr::HeCapMac(_)
    ));
    assert!(matches!(
        entries[0].attributes[2],
        Nl80211BandIftypeAttr::HeCapPhy(_)
    ));
    assert!(matches!(
        entries[0].attributes[3],
        Nl80211BandIftypeAttr::HeCapMcsSet(_)
    ));
    assert!(matches!(
        entries[0].attributes[4],
        Nl80211BandIftypeAttr::HeCapPpeThreshold(_)
    ));
    assert_eq!(
        entries[0].attributes[5],
        Nl80211BandIftypeAttr::VendorElems(vec![
            0xdd, 0x06, 0x00, 0x17, 0x35, 0x08, 0x01, 0x00,
        ])
    );
    assert!(matches!(
        entries[1].attributes[1],
        Nl80211BandIftypeAttr::HeCapMac(_)
    ));
    assert!(matches!(
        entries[1].attributes[2],
        Nl80211BandIftypeAttr::HeCapPhy(_)
    ));
    assert!(matches!(
        entries[1].attributes[3],
        Nl80211BandIftypeAttr::HeCapMcsSet(_)
    ));
    assert!(matches!(
        entries[1].attributes[4],
        Nl80211BandIftypeAttr::HeCapPpeThreshold(_)
    ));

    let Nl80211BandIftypeAttr::HeCapPhy(phy) = &entries[0].attributes[2] else {
        unreachable!()
    };
    assert_eq!(
        phy.0,
        [0x0c, 0x3f, 0x0e, 0x09, 0xfd, 0x09, 0x8c, 0x16, 0x0f, 0xf0, 0x01,]
    );
    assert_eq!(phy.supported_channel_width_set(), 0b110);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// NL80211_BAND_ATTR_IFTYPE_DATA entry 3 (mesh point) of the 6 GHz band in
// NL80211_CMD_NEW_WIPHY, captured on an `nlmon` interface while hostapd 2.12
// and wpa_supplicant 2.12 ran on mac80211_hwsim radios of Linux 7.3. The EHT
// PHY Capabilities Information field has PPE Thresholds Present set to 0,
// so the kernel reports an empty EHT PPE Thresholds field.
#[cfg(not(target_endian = "big"))]
#[test]
fn parse_iftype_data_6ghz_mesh_point() {
    let raw = vec![
        0xa4, 0x00, 0x03, 0x00, 0x08, 0x00, 0x01, 0x00, 0x04, 0x00, 0x07, 0x00,
        0x0a, 0x00, 0x02, 0x00, 0x01, 0x70, 0x80, 0x1a, 0x40, 0x00, 0x00, 0x00,
        0x0f, 0x00, 0x03, 0x00, 0x1c, 0xbf, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x04, 0x00, 0xfa, 0xff, 0xfa, 0xff,
        0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0x1d, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x0d, 0x00, 0x09, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x0a, 0x00, 0x88, 0x88, 0x88, 0x88,
        0x88, 0x88, 0x88, 0x88, 0x88, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0b, 0x00,
        0x0a, 0x00, 0x0c, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x09, 0x00, 0x0d, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x06, 0x00, 0xff, 0x3e, 0x00, 0x00,
    ];

    let parsed =
        Nl80211BandIftypeData::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();

    assert_eq!(parsed.index, 3);
    assert_eq!(
        parsed.attributes[0],
        Nl80211BandIftypeAttr::IfTypes(vec![Nl80211InterfaceType::MeshPoint])
    );
    assert_eq!(
        parsed.attributes[8],
        Nl80211BandIftypeAttr::EhtCapPpe(Ieee80211EhtPpeThres(Vec::new()))
    );

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);

    let Nl80211BandIftypeAttr::HeCapMac(he_mac) = &parsed.attributes[1] else {
        panic!("expected HE MAC capabilities, got {parsed:?}");
    };
    assert_eq!(he_mac.0, [0x01, 0x70, 0x80, 0x1a, 0x40, 0x00]);
    let Nl80211BandIftypeAttr::HeCapPhy(he_phy) = &parsed.attributes[2] else {
        panic!("expected HE PHY capabilities, got {parsed:?}");
    };
    assert_eq!(
        he_phy.0,
        [0x1c, 0xbf, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    );
    assert_eq!(he_phy.supported_channel_width_set(), 0b1110);
    let Nl80211BandIftypeAttr::HeCapPpeThreshold(he_ppe) =
        &parsed.attributes[4]
    else {
        panic!("expected HE PPE Thresholds, got {parsed:?}");
    };
    assert_eq!(he_ppe.0, [0; Ieee80211HePpeThreshold::LENGTH]);
    let Nl80211BandIftypeAttr::He6ghzCapa(he_6ghz) = &parsed.attributes[11]
    else {
        panic!("expected HE 6 GHz capabilities, got {parsed:?}");
    };
    assert_eq!(he_6ghz.0, [0xff, 0x3e]);
    assert_eq!(he_6ghz.minimum_mpdu_start_spacing(), 7);
    assert_eq!(he_6ghz.maximum_a_mpdu_length_exponent(), 7);
    assert_eq!(he_6ghz.maximum_mpdu_length(), 3);
    assert_eq!(he_6ghz.sm_power_save(), 3);
    assert!(he_6ghz.rd_responder());
    assert!(he_6ghz.rx_antenna_pattern_consistency());
    assert!(he_6ghz.tx_antenna_pattern_consistency());

    // HE fields cut short are rejected instead of zero padded.
    assert!(Ieee80211HeMacCapInfo::parse(&he_mac.0[..5]).is_err());
    assert!(Ieee80211HePhyCapInfo::parse(&he_phy.0[..10]).is_err());
    assert!(Ieee80211HePpeThreshold::parse(&he_ppe.0[..24]).is_err());
    assert!(Ieee80211He6GhzCapa::parse(&he_6ghz.0[..1]).is_err());

    let Nl80211BandIftypeAttr::EhtCapMac(mac) = &parsed.attributes[5] else {
        panic!("expected EHT MAC capabilities, got {parsed:?}");
    };
    assert_eq!(mac.0, [0x06, 0x00]);
    let Nl80211BandIftypeAttr::EhtCapPhy(phy) = &parsed.attributes[6] else {
        panic!("expected EHT PHY capabilities, got {parsed:?}");
    };
    assert_eq!(
        phy.0,
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    );
    let Nl80211BandIftypeAttr::EhtCapMcsSet(
        Ieee80211EhtMcsNssSupp::MoreThan20Mhz(mcs),
    ) = &parsed.attributes[7]
    else {
        panic!("expected EHT-MCS maps up to 320 MHz, got {parsed:?}");
    };
    let map = Ieee80211EhtMcsNssSuppBw {
        rx_tx_mcs9_max_nss: 0x88,
        rx_tx_mcs11_max_nss: 0x88,
        rx_tx_mcs13_max_nss: 0x88,
    };
    assert_eq!(mcs.mhz_80, map);
    assert_eq!(mcs.mhz_160, map);
    assert_eq!(mcs.mhz_320, map);

    // Fields cut short are rejected instead of zero padded or panicking.
    assert!(Ieee80211EhtMacCapInfo::parse(&mac.0[..1]).is_err());
    assert!(Ieee80211EhtPhyCapInfo::parse(&phy.0[..8]).is_err());
    let mut mcs_raw = Vec::new();
    mcs.emit(&mut mcs_raw).unwrap();
    for len in 0..mcs_raw.len() {
        assert!(
            Ieee80211EhtMcsNssSuppMoreThan20Mhz::parse(&mcs_raw[..len])
                .is_err(),
            "{len} octets of EHT-MCS maps must be rejected"
        );
    }
}

// NL80211_BAND_ATTR_IFTYPE_DATA entry 1 (station and P2P client) of the
// 2.4 GHz band in NL80211_CMD_NEW_WIPHY, captured on an `nlmon` interface
// while hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of
// Linux 7.3. The EHT PPE Thresholds field holds 2 octets: NSS_PE and RU
// Index Bitmask are 0, so it carries no PPE Thresholds Info.
#[cfg(not(target_endian = "big"))]
#[test]
fn parse_iftype_data_2ghz_station() {
    let raw = vec![
        0x9c, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02, 0x00,
        0x04, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x02, 0x00, 0x01, 0x78, 0xc8, 0x1a,
        0x40, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x03, 0x00, 0x02, 0xbf, 0xce, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x04, 0x00,
        0xfa, 0xff, 0xfa, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x1d, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x08, 0x00,
        0x07, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x09, 0x00, 0x7c, 0x00, 0x00, 0xfe,
        0xff, 0xff, 0x7f, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x0a, 0x00,
        0x88, 0x88, 0x88, 0x00, 0x06, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x0c, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x09, 0x00, 0x0d, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let parsed =
        Nl80211BandIftypeData::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();

    assert_eq!(parsed.index, 1);
    assert_eq!(
        parsed.attributes[0],
        Nl80211BandIftypeAttr::IfTypes(vec![
            Nl80211InterfaceType::Station,
            Nl80211InterfaceType::P2pClient,
        ])
    );
    assert_eq!(
        parsed.attributes[8],
        Nl80211BandIftypeAttr::EhtCapPpe(Ieee80211EhtPpeThres(vec![0, 0]))
    );

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn operating_class_channel_to_freq_2ghz() {
    assert_eq!(
        Ieee80211OperatingClass::from(81).channel_to_freq(1),
        Some(2412)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(81).channel_to_freq(6),
        Some(2437)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(81).channel_to_freq(13),
        Some(2472)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(82).channel_to_freq(14),
        Some(2484)
    );
    assert_eq!(Ieee80211OperatingClass::from(81).channel_to_freq(14), None);
}

#[test]
fn operating_class_channel_to_freq_5ghz() {
    assert_eq!(
        Ieee80211OperatingClass::from(115).channel_to_freq(36),
        Some(5180)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(124).channel_to_freq(149),
        Some(5745)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(128).channel_to_freq(177),
        Some(5885)
    );
    assert_eq!(Ieee80211OperatingClass::from(115).channel_to_freq(20), None);
}

#[test]
fn operating_class_channel_to_freq_6ghz() {
    assert_eq!(
        Ieee80211OperatingClass::from(131).channel_to_freq(1),
        Some(5955)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(131).channel_to_freq(5),
        Some(5975)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(155).channel_to_freq(233),
        Some(7115)
    );
    assert_eq!(Ieee80211OperatingClass::from(131).channel_to_freq(2), None);
}

#[test]
fn operating_class_channel_to_freq_unknown() {
    assert_eq!(Ieee80211OperatingClass::from(200).channel_to_freq(1), None);
    assert_eq!(Ieee80211OperatingClass::from(0).channel_to_freq(6), None);
}
