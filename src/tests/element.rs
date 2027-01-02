// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DefaultNla, Emitable, EncodeErrorKind, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};

use crate::{
    element::{
        Ieee80211ElementBuffer, Ieee80211ElementCountry,
        Ieee80211ElementSubBand, ELEMENT_ID_EXTENSION, ELEMENT_ID_MDIE,
        ELEMENT_ID_RSN,
    },
    Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211EhtMacCapInfo,
    Ieee80211EhtMcsNssSupp, Ieee80211EhtMcsNssSuppBw, Ieee80211EhtPhyCapInfo,
    Ieee80211EhtPpeThres, Ieee80211Element,
    Ieee80211ElementBssIntolerantChannelReport,
    Ieee80211ElementBssMaxIdlePeriod, Ieee80211ElementCountryEnvironment,
    Ieee80211ElementCountryTriplet, Ieee80211ElementEhtCap,
    Ieee80211ElementHeCap, Ieee80211ElementHtCap,
    Ieee80211ElementIbssParameterSet, Ieee80211ElementOperating,
    Ieee80211ElementPowerCapability, Ieee80211ElementRmEnabledCapabilities,
    Ieee80211ElementRsn, Ieee80211ElementRsnExt,
    Ieee80211ElementSupportedOperatingClasses, Ieee80211ElementVhtCap,
    Ieee80211Elements, Ieee80211ExtendedCapability, Ieee80211HeMacCapInfo,
    Ieee80211HeMcsNssSupp, Ieee80211HePhyCapInfo, Ieee80211HtAMpduPara,
    Ieee80211HtAselCaps, Ieee80211HtCaps, Ieee80211HtExtendedCap,
    Ieee80211HtMcsInfo, Ieee80211HtTransmitBeamformingCaps,
    Ieee80211HtTxParameter, Ieee80211IdleOptions, Ieee80211OperatingClass,
    Ieee80211Pmkid, Ieee80211RateAndSelector, Ieee80211RmEnabledCapabilities,
    Ieee80211RsnCapabilities, Ieee80211RsnExtCapabilities, Ieee80211SenderRole,
    Ieee80211VhtCapInfo, Ieee80211VhtMcsInfo, Nl80211Attr, Nl80211Ssid,
};

fn captured_supported_operating_classes() -> Ieee80211Element {
    Ieee80211Element::SupportedOperatingClasses(
        Ieee80211ElementSupportedOperatingClasses {
            current_operating_class: Ieee80211OperatingClass::Global2_4GHz(81),
            operating_classes: [
                81, 82, 83, 84, 115, 116, 117, 118, 119, 120, 121, 122, 123,
                124, 125, 126, 127, 128, 129,
            ]
            .map(Ieee80211OperatingClass::from)
            .to_vec(),
            current_operating_class_extension: None,
            operating_class_duples: Some(vec![[
                Ieee80211OperatingClass::Global5GHz(130),
                Ieee80211OperatingClass::Global5GHz(128),
            ]]),
        },
    )
}

#[test]
fn ssid() {
    let val: Ieee80211Element =
        Ieee80211Element::Ssid(Nl80211Ssid::new("test-ssid").unwrap());
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(<Ieee80211Element>::parse(&buffer).unwrap(), val);
}

#[test]
fn suite_values_match_kernel_constants() {
    assert_eq!(0x000fac04, u32::from(Ieee80211CipherSuite::Ccmp128));
    assert_eq!(
        Ieee80211CipherSuite::Ccmp128,
        Ieee80211CipherSuite::from(0x000fac04)
    );
    assert_eq!(0x000fac08, u32::from(Ieee80211AkmSuite::Sae));
    assert_eq!(Ieee80211AkmSuite::Sae, Ieee80211AkmSuite::from(0x000fac08));
}

#[test]
fn rates_and_selectors() {
    let val: Ieee80211Element =
        Ieee80211Element::SupportedRatesAndSelectors(vec![
            Ieee80211RateAndSelector::BssBasicRateSet(1),
            Ieee80211RateAndSelector::Rate(1),
            Ieee80211RateAndSelector::SelectorHt,
            Ieee80211RateAndSelector::SelectorVht,
            Ieee80211RateAndSelector::SelectorGlk,
            Ieee80211RateAndSelector::SelectorEht,
        ]);
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(<Ieee80211Element>::parse(&buffer).unwrap(), val,);
}

#[test]
fn extended_rates_and_selectors() {
    let val: Ieee80211Element =
        Ieee80211Element::ExtendedSupportedRatesAndSelectors(vec![
            Ieee80211RateAndSelector::Rate(48),
            Ieee80211RateAndSelector::Rate(72),
            Ieee80211RateAndSelector::Rate(96),
            Ieee80211RateAndSelector::Rate(108),
        ]);
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(buffer[..2], [50, 4]);
    assert_eq!(<Ieee80211Element>::parse(&buffer).unwrap(), val);
}

#[test]
fn channel() {
    let val: Ieee80211Element = Ieee80211Element::Channel(7);
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(<Ieee80211Element>::parse(&buffer).unwrap(), val,);
}

#[test]
fn ibss_parameter_set() {
    let val = Ieee80211Element::IbssParameterSet(
        Ieee80211ElementIbssParameterSet::new(10),
    );
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(buffer, vec![6, 2, 10, 0]);
    assert_eq!(Ieee80211Element::parse(&buffer).unwrap(), val);
}

#[test]
fn bss_intolerant_channel_report() {
    let val = Ieee80211Element::BssIntolerantChannelReport(
        Ieee80211ElementBssIntolerantChannelReport::new(
            Ieee80211OperatingClass::Global2_4GHz(81),
            vec![1, 6, 11],
        ),
    );
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(buffer, vec![73, 4, 81, 1, 6, 11]);
    assert_eq!(Ieee80211Element::parse(&buffer).unwrap(), val);
}

#[test]
fn bss_max_idle_period() {
    let val = Ieee80211Element::BssMaxIdlePeriod(
        Ieee80211ElementBssMaxIdlePeriod::new(
            300,
            Ieee80211IdleOptions::ProtectedKeepAliveRequired,
        ),
    );
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(buffer, vec![90, 3, 0x2c, 0x01, 0x01]);
    assert_eq!(Ieee80211Element::parse(&buffer).unwrap(), val);
}

// Country elements of hostapd 2.12 with `ieee80211d=1`, captured on an
// `nlmon` interface on mac80211_hwsim radios of Linux 7.3: the start of the
// NL80211_ATTR_BEACON_TAIL of NL80211_CMD_START_AP requests. Here a US BSS
// on 5 GHz channel 36 lists the channels it can use, 36 to 48 at 23 dBm and
// 149 to 165 at 30 dBm, in Subband triplets, then pads the element to an
// even length.
#[test]
fn country_subband_captured() {
    let raw = vec![
        0x07, 0x0a, 0x55, 0x53, 0x20, 0x24, 0x04, 0x17, 0x95, 0x05, 0x1e, 0x00,
    ];
    let val = Ieee80211Element::Country(Ieee80211ElementCountry::new(
        *b"US",
        Ieee80211ElementCountryEnvironment::IndoorAndOutdoor,
        vec![
            Ieee80211ElementCountryTriplet::Subband(Ieee80211ElementSubBand {
                channel_start: 36,
                channel_count: 4,
                max_power_level: 23,
            }),
            Ieee80211ElementCountryTriplet::Subband(Ieee80211ElementSubBand {
                channel_start: 149,
                channel_count: 5,
                max_power_level: 30,
            }),
        ],
    ));
    assert_eq!(<Ieee80211Element>::parse(&raw).unwrap(), val);
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);

    // The Country String is kept as octets, ASCII or not.
    let mut other = raw.clone();
    other[2] = 0xc3;
    let Ieee80211Element::Country(country) =
        <Ieee80211Element>::parse(&other).unwrap()
    else {
        panic!("not a Country element");
    };
    assert_eq!(country.country, [0xc3, b'S']);
}

// Captured as above, from a DE BSS on 6 GHz channel 5. In the 6 GHz band,
// the Country String names the operating class table in use, Table E-4,
// and the Triplet field holds an Operating triplet for operating class 131,
// then a Subband triplet for channels 1 to 93 whose Maximum Transmit Power
// Level is reserved.
#[test]
fn country_operating_captured() {
    let raw = vec![
        0x07, 0x0a, 0x44, 0x45, 0x04, 0xc9, 0x83, 0x00, 0x01, 0x18, 0x00, 0x00,
    ];
    let val = Ieee80211Element::Country(Ieee80211ElementCountry::new(
        *b"DE",
        Ieee80211ElementCountryEnvironment::OperatingClassTable(4),
        vec![
            Ieee80211ElementCountryTriplet::Operating(
                Ieee80211ElementOperating {
                    extension_id: 201,
                    operating_class: 131,
                    coverage_class: 0,
                },
            ),
            Ieee80211ElementCountryTriplet::Subband(Ieee80211ElementSubBand {
                channel_start: 1,
                channel_count: 24,
                max_power_level: 0,
            }),
        ],
    ));
    assert_eq!(<Ieee80211Element>::parse(&raw).unwrap(), val);
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);
}

#[test]
fn country_requires_triplets_and_valid_padding() {
    let empty = Ieee80211Element::Country(Ieee80211ElementCountry::new(
        *b"US",
        Ieee80211ElementCountryEnvironment::IndoorAndOutdoor,
        Vec::new(),
    ));
    let mut buffer = Vec::new();
    assert!(empty.emit(&mut buffer).is_err());

    assert!(
        Ieee80211ElementCountry::parse(&[b'U', b'S', b' ', 1, 2, 3]).is_ok()
    );
    assert!(Ieee80211ElementCountry::parse(&[
        b'U', b'S', b' ', 1, 2, 3, 4, 5, 6
    ])
    .is_err());
    assert!(Ieee80211ElementCountry::parse(&[
        b'U', b'S', b' ', 1, 2, 3, 0, 0, 0, 1
    ])
    .is_err());
}

#[test]
fn pmkid_requires_exact_length() {
    let raw = [0x11; Ieee80211Pmkid::LENGTH];
    assert_eq!(
        Ieee80211Pmkid::parse(&raw).unwrap(),
        Ieee80211Pmkid([0x11; 16])
    );
    assert!(Ieee80211Pmkid::parse(&raw[..15]).is_err());
    assert!(Ieee80211Pmkid::parse(&[0x11; 17]).is_err());
}

#[test]
fn rsn_rejects_counts_above_u16() {
    let mut rsn = Ieee80211ElementRsn {
        version: 1,
        group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
        pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128; 65536],
        akm_suites: Vec::new(),
        rsn_capabilities: None,
        pmkids: Vec::new(),
        group_mgmt_cipher: None,
    };
    let mut buf = Vec::new();
    let err = rsn.emit(&mut buf).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::TooLarge);
    assert!(buf.is_empty());

    rsn.pairwise_ciphers = vec![Ieee80211CipherSuite::Ccmp128];
    rsn.akm_suites = vec![Ieee80211AkmSuite::Psk; 65536];
    let err = rsn.emit(&mut buf).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::TooLarge);
    assert!(buf.is_empty());

    rsn.akm_suites = vec![Ieee80211AkmSuite::Psk];
    rsn.rsn_capabilities = Some(Ieee80211RsnCapabilities::empty());
    rsn.pmkids = vec![Ieee80211Pmkid([0; 16]); 65536];
    let err = rsn.emit(&mut buf).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::TooLarge);
    assert!(buf.is_empty());
}

#[test]
fn rsn() {
    let val: Ieee80211Element = Ieee80211Element::Rsn(Ieee80211ElementRsn {
        version: 1,
        group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
        pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128],
        akm_suites: vec![Ieee80211AkmSuite::Psk],
        rsn_capabilities: None,
        pmkids: Vec::new(),
        group_mgmt_cipher: None,
    });
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(<Ieee80211Element>::parse(&buffer).unwrap(), val,);
}

// Extended RSN Capabilities element (RSNXE) advertising SAE Hash-to-Element.
// `f4 01 20` was captured from a hostapd WPA3 AP's beacon on an nlmon monitor:
// element id 244, length 1, value 0x20 (Field length subfield 0, SAE-H2E bit).
#[test]
fn rsn_ext_sae_h2e_captured() {
    let raw = vec![0xf4, 0x01, 0x20];
    let val = Ieee80211Element::RsnExt(Ieee80211ElementRsnExt {
        capabilities: Ieee80211RsnExtCapabilities::SaeH2e,
    });
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);
    assert_eq!(<Ieee80211Element>::parse(&raw).unwrap(), val);
}

#[test]
fn rsn_ext_multi_octet() {
    // SsidProtection is bit 21 -> requires a 3-octet field (Field length 2).
    let val = Ieee80211Element::RsnExt(Ieee80211ElementRsnExt {
        capabilities: Ieee80211RsnExtCapabilities::SaeH2e
            | Ieee80211RsnExtCapabilities::SsidProtection,
    });
    // id, len=3, then field: octet0 = len-nibble(2) | SAE-H2E(0x20) = 0x22,
    // octet1 = 0, octet2 = bit21 = 0x20.
    assert_eq!(
        {
            let mut b = Vec::new();
            val.emit(&mut b).unwrap();
            b
        },
        vec![0xf4, 0x03, 0x22, 0x00, 0x20],
    );
    let raw = vec![0xf4, 0x03, 0x22, 0x00, 0x20];
    assert_eq!(<Ieee80211Element>::parse(&raw).unwrap(), val);
}

// A capability bit beyond the u32 range (a 5-octet field with a bit in the
// 5th octet) must round-trip, exercising the u128 backing storage. The Field
// length subfield is 4 (n - 1 = 5 - 1).
#[test]
fn rsn_ext_beyond_u32() {
    let raw = vec![0xf4, 0x05, 0x04, 0x00, 0x00, 0x00, 0x80];
    let val = <Ieee80211Element>::parse(&raw).unwrap();
    let mut buffer = Vec::new();
    val.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);
}

// The Field length subfield (low nibble of the first octet) is authoritative:
// trailing bytes beyond it must not be parsed as extra capability bits. Here
// the subfield says n = 1 (one octet, SAE-H2E) but a stray 0xff trails it.
#[test]
fn rsn_ext_ignores_trailing_bytes() {
    let payload = vec![0x20, 0xff];
    let parsed = Ieee80211ElementRsnExt::parse(&payload).unwrap();
    assert_eq!(
        parsed.capabilities,
        Ieee80211RsnExtCapabilities::SaeH2e,
        "trailing 0xff beyond the field length must be ignored"
    );
}

#[test]
fn rsn_ext_rejects_truncated_field() {
    assert!(Ieee80211ElementRsnExt::parse(&[0x02]).is_err());
    assert!(Ieee80211ElementRsnExt::parse(&[0x22, 0x00]).is_err());
}

/// Build an IE buffer from (id, body) pairs.
fn ies(parts: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, body) in parts {
        out.push(*id);
        out.push(body.len() as u8);
        out.extend_from_slice(body);
    }
    out
}

/// The element header is a two-octet zerocopy struct: only the Length
/// octets that follow it belong to the element, so the next element of an
/// information element buffer is never read as part of its body.
#[test]
fn test_element_buffer_split() {
    let buf = ies(&[
        (ELEMENT_ID_RSN, &[0x01, 0x00]),
        (ELEMENT_ID_MDIE, &[0x02, 0x03, 0x00]),
    ]);
    let (header, body) = Ieee80211ElementBuffer::split(&buf).unwrap();
    assert_eq!(*header, Ieee80211ElementBuffer::new(ELEMENT_ID_RSN, 2));
    assert_eq!(header.buffer_len(), 4);
    assert_eq!(body, &[0x01, 0x00]);

    // An element with an empty body is still an element.
    let (header, body) = Ieee80211ElementBuffer::split(&[73, 0]).unwrap();
    assert_eq!(*header, Ieee80211ElementBuffer::new(73, 0));
    assert_eq!(header.buffer_len(), 2);
    assert!(body.is_empty());

    // An element that is not complete is refused instead of reading the
    // octets that follow it.
    assert!(Ieee80211ElementBuffer::split(&[]).is_err());
    assert!(Ieee80211ElementBuffer::split(&[ELEMENT_ID_RSN]).is_err());
    assert!(Ieee80211ElementBuffer::split(&buf[..3]).is_err());
}

/// Extensible elements (Element ID 255) carry the Element ID Extension as
/// their first body octet; other elements do not have one.
#[test]
fn test_element_buffer_element_id_ext() {
    // Extension ID 35 is the HE Capabilities element.
    let he = ies(&[(ELEMENT_ID_EXTENSION, &[35, 0x11])]);
    let (header, body) = Ieee80211ElementBuffer::split(&he).unwrap();
    assert!(header.has_element_id_ext());
    assert_eq!(header.element_id_ext(body), Some(35));
    // An extensible element without the Element ID Extension field has no
    // extension ID to report.
    assert_eq!(header.element_id_ext(&[]), None);

    let rsne = ies(&[(ELEMENT_ID_RSN, &[0x01, 0x00])]);
    let (header, body) = Ieee80211ElementBuffer::split(&rsne).unwrap();
    assert!(!header.has_element_id_ext());
    assert_eq!(header.element_id_ext(body), None);
}

/// An element buffer too short for its header or for the body its Length
/// field promises is refused, not sliced out of bounds.
#[test]
fn test_element_parse_truncated() {
    let buf = ies(&[(ELEMENT_ID_RSN, &[0x01, 0x00])]);
    assert!(<Ieee80211Element>::parse(&[]).is_err());
    assert!(<Ieee80211Element>::parse(&[ELEMENT_ID_RSN]).is_err());
    assert!(<Ieee80211Element>::parse(&buf[..3]).is_err());
    assert!(<Ieee80211Element>::parse(&buf).is_ok());
}

// The Supported Operating Classes element of the captured FullMAC
// NL80211_CMD_CONNECT request in `tests/connect.rs`: element ID 59, length
// 3, current operating class 81 and the 1-octet operating classes 81 and 82,
// with no optional delimiter sequences.
#[test]
fn test_supported_operating_classes_without_delimiters() {
    let raw = vec![0x3b, 0x03, 0x51, 0x51, 0x52];
    let element = Ieee80211Element::parse(&raw).unwrap();
    assert_eq!(
        element,
        Ieee80211Element::SupportedOperatingClasses(
            Ieee80211ElementSupportedOperatingClasses::new(
                Ieee80211OperatingClass::Global2_4GHz(81),
                vec![
                    Ieee80211OperatingClass::Global2_4GHz(81),
                    Ieee80211OperatingClass::Global2_4GHz(82),
                ],
            ),
        )
    );
    let mut buffer = Vec::new();
    element.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);
}

#[test]
fn test_supported_operating_classes_extension_round_trip() {
    let element = Ieee80211Element::SupportedOperatingClasses(
        Ieee80211ElementSupportedOperatingClasses {
            current_operating_class: Ieee80211OperatingClass::Global5GHz(130),
            operating_classes: vec![Ieee80211OperatingClass::Global2_4GHz(81)],
            current_operating_class_extension: Some(vec![
                Ieee80211OperatingClass::Global5GHz(128),
            ]),
            operating_class_duples: Some(vec![]),
        },
    );
    let mut buffer = Vec::new();
    element.emit(&mut buffer).unwrap();
    assert_eq!(buffer, vec![0x3b, 0x05, 130, 81, 130, 128, 0]);
    assert_eq!(Ieee80211Element::parse(&buffer).unwrap(), element);
}

#[test]
fn test_supported_operating_classes_invalid_body() {
    // The Current Operating Class field is mandatory.
    assert!(Ieee80211Element::parse(&[0x3b, 0x00]).is_err());
    // A duple sequence always holds 2-octet entries.
    assert!(Ieee80211Element::parse(&[0x3b, 0x03, 81, 0, 130]).is_err());
}

// The NL80211_ATTR_IE of the NL80211_CMD_ASSOCIATE request of a WPA3-SAE
// station reconnecting with PMKSA caching, captured on an `nlmon` interface
// while hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of
// Linux 7.3: an RSNE with the cached PMKID and BIP-CMAC-128, the Extended
// Capabilities and Supported Operating Classes elements, then an RSNXE with
// SAE Hash-to-Element.
#[test]
fn test_sae_pmksa_caching_association_ies() {
    let mut raw = vec![
        0x30, 0x2a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, 0xcc, 0x00, 0x01, 0x00,
        0xc6, 0x1d, 0xa0, 0xc5, 0x64, 0xfb, 0xe5, 0x32, 0x05, 0xda, 0x01, 0xdd,
        0x00, 0xb1, 0x5d, 0x45, 0x00, 0x0f, 0xac, 0x06, 0x7f, 0x0a, 0x04, 0x00,
        0x4a, 0x02, 0x01, 0x40, 0x00, 0x40, 0x00, 0x01, 0x3b, 0x17, 0x51, 0x51,
        0x52, 0x53, 0x54, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b,
        0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x00, 0x82, 0x80, 0xf4, 0x01, 0x20,
    ];
    let expected = Ieee80211Elements(vec![
        Ieee80211Element::Rsn(Ieee80211ElementRsn {
            version: 1,
            group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
            pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128],
            akm_suites: vec![Ieee80211AkmSuite::Sae],
            rsn_capabilities: Some(
                Ieee80211RsnCapabilities::PtksaReplayCount2
                    | Ieee80211RsnCapabilities::PtksaReplayCount4
                    | Ieee80211RsnCapabilities::Mfpr
                    | Ieee80211RsnCapabilities::Mfpc,
            ),
            pmkids: vec![Ieee80211Pmkid(raw[24..40].try_into().unwrap())],
            group_mgmt_cipher: Some(Ieee80211CipherSuite::BipCmac128),
        }),
        Ieee80211Element::ExtendedCapability(Ieee80211ExtendedCapability(
            raw[46..56].to_vec(),
        )),
        captured_supported_operating_classes(),
        Ieee80211Element::RsnExt(Ieee80211ElementRsnExt {
            capabilities: Ieee80211RsnExtCapabilities::SaeH2e,
        }),
    ]);
    assert_eq!(Ieee80211Elements::parse(&raw).unwrap(), expected);
    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);

    // The Length field holds at most 255 octets: repeating the PMKID 14
    // times makes a 250-octet RSNE body, 15 times a 266-octet one that is
    // refused instead of emitted with a wrapped Length.
    let Ieee80211Element::Rsn(mut rsn) = expected.0[0].clone() else {
        unreachable!()
    };
    rsn.pmkids = vec![rsn.pmkids[0]; 14];
    let mut buffer = Vec::new();
    Ieee80211Element::Rsn(rsn.clone())
        .emit(&mut buffer)
        .unwrap();
    assert_eq!(buffer[..2], [ELEMENT_ID_RSN, 250]);
    assert_eq!(
        Ieee80211Element::parse(&buffer).unwrap(),
        Ieee80211Element::Rsn(rsn.clone())
    );
    rsn.pmkids.push(rsn.pmkids[0]);
    let mut buffer = Vec::new();
    let err = Ieee80211Element::Rsn(rsn).emit(&mut buffer).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::TooLarge);
    assert!(buffer.is_empty());

    // A trailing element shorter than its Length field ends the list.
    assert_eq!(
        Ieee80211Elements::parse(&raw[..raw.len() - 1]).unwrap().0,
        &expected.0[..3]
    );

    // The Length octet bounds the RSNE body: one octet less cuts the group
    // management cipher suite, which is then not read from the Extended
    // Capabilities element that follows.
    raw[1] -= 1;
    let Ieee80211Element::Rsn(rsn) = Ieee80211Element::parse(&raw).unwrap()
    else {
        panic!("not an RSNE");
    };
    assert_eq!(rsn.pmkids.len(), 1);
    assert_eq!(rsn.group_mgmt_cipher, None);
}

// The NL80211_ATTR_IE of the NL80211_CMD_ASSOCIATE request of a WPA2-PSK
// station with optional management frame protection, operating channel
// validation and Extended Key ID, captured on an `nlmon` interface while
// hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of Linux
// 7.3: an RSNE with the MFPC, Extended Key ID and OCVC capabilities and
// BIP-CMAC-128, then the Extended Capabilities and Supported Operating
// Classes elements.
#[test]
fn test_ocv_ext_key_id_association_ies() {
    let mut raw = vec![
        0x30, 0x1a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x80, 0x60, 0x00, 0x00,
        0x00, 0x0f, 0xac, 0x06, 0x7f, 0x0a, 0x04, 0x00, 0x4a, 0x02, 0x01, 0x40,
        0x00, 0x40, 0x00, 0x01, 0x3b, 0x17, 0x51, 0x51, 0x52, 0x53, 0x54, 0x73,
        0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
        0x80, 0x81, 0x00, 0x82, 0x80,
    ];
    let expected = Ieee80211Elements(vec![
        Ieee80211Element::Rsn(Ieee80211ElementRsn {
            version: 1,
            group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
            pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128],
            akm_suites: vec![Ieee80211AkmSuite::Psk],
            rsn_capabilities: Some(
                Ieee80211RsnCapabilities::Mfpc
                    | Ieee80211RsnCapabilities::ExtendedKeyIdPtksa
                    | Ieee80211RsnCapabilities::Ocvc,
            ),
            pmkids: Vec::new(),
            group_mgmt_cipher: Some(Ieee80211CipherSuite::BipCmac128),
        }),
        Ieee80211Element::ExtendedCapability(Ieee80211ExtendedCapability(
            raw[30..40].to_vec(),
        )),
        captured_supported_operating_classes(),
    ]);
    assert_eq!(Ieee80211Elements::parse(&raw).unwrap(), expected);
    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);

    // Every field after the Version field needs all the fields before it.
    // Without the group management cipher suite, nothing needs the PMKID
    // Count field and the RSNE ends after the RSN Capabilities field.
    let Ieee80211Element::Rsn(rsn) = &expected.0[0] else {
        unreachable!()
    };
    let mut truncated = rsn.clone();
    truncated.group_mgmt_cipher = None;
    let mut buffer = Vec::new();
    Ieee80211Element::Rsn(truncated).emit(&mut buffer).unwrap();
    assert_eq!(buffer, [&[ELEMENT_ID_RSN, 20][..], &raw[2..22]].concat());
    // A field set after an absent one cannot be emitted.
    let absent: [fn(&mut Ieee80211ElementRsn); 4] = [
        |rsn| rsn.group_cipher = None,
        |rsn| rsn.pairwise_ciphers.clear(),
        |rsn| rsn.akm_suites.clear(),
        |rsn| rsn.rsn_capabilities = None,
    ];
    for clear in absent {
        let mut rsn = rsn.clone();
        clear(&mut rsn);
        let mut buffer = Vec::new();
        let err = Ieee80211Element::Rsn(rsn).emit(&mut buffer).unwrap_err();
        assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
        assert!(buffer.is_empty());
    }

    // The Length octet bounds the RSNE body: a Length that stops inside the
    // RSN Capabilities field leaves no capabilities and no group management
    // cipher suite to read.
    raw[1] = 19;
    let Ieee80211Element::Rsn(rsn) = Ieee80211Element::parse(&raw).unwrap()
    else {
        panic!("not an RSNE");
    };
    assert_eq!(rsn.akm_suites, vec![Ieee80211AkmSuite::Psk]);
    assert_eq!(rsn.rsn_capabilities, None);
    assert_eq!(rsn.group_mgmt_cipher, None);
}

fn check_capability_extension(ie: &Ieee80211Element) {
    let mut buf = Vec::new();
    ie.emit(&mut buf).unwrap();
    buf[1] += 2;
    buf.extend_from_slice(&[0x80, 0]);
    let parsed = Ieee80211Element::parse(&buf).unwrap();
    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, buf);

    let attr = match parsed {
        Ieee80211Element::HtCapability(cap) => {
            assert_eq!(cap.extra, [0x80, 0]);
            Nl80211Attr::HtCapability(cap)
        }
        Ieee80211Element::VhtCapability(cap) => {
            assert_eq!(cap.extra, [0x80, 0]);
            Nl80211Attr::VhtCapability(cap)
        }
        _ => panic!("expected an HT or VHT Capabilities element"),
    };
    assert!(attr.emit(&mut Vec::new()).is_err());
    let mut nla = Vec::new();
    DefaultNla::new(attr.kind(), buf[2..].to_vec())
        .emit(&mut nla)
        .unwrap();
    assert!(Nl80211Attr::parse(&NlaBuffer::new(&nla).unwrap()).is_err());
}

// The NL80211_ATTR_REQ_IE of the NL80211_CMD_ASSOCIATE event of a WPA2-PSK
// station, captured on an `nlmon` interface while hostapd 2.12 and
// wpa_supplicant 2.12 ran on mac80211_hwsim radios of Linux 7.3: the elements
// of its Association Request frame, among them the HT and HE Capabilities
// elements.
#[test]
fn test_psk_association_ht_he_ies() {
    let raw = vec![
        0x00, 0x0c, 0x6e, 0x6c, 0x63, 0x61, 0x70, 0x2d, 0x68, 0x69, 0x64, 0x64,
        0x65, 0x6e, 0x01, 0x08, 0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18, 0x24,
        0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x21, 0x02, 0x00, 0x14, 0x30, 0x14,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00, 0x2d, 0x1a, 0xfe, 0x13,
        0x1b, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x7f, 0x0a, 0x04, 0x00, 0x4a, 0x02, 0x01, 0x40, 0x00, 0x40, 0x00, 0x01,
        0xff, 0x16, 0x23, 0x01, 0x78, 0xc8, 0x1a, 0x40, 0x00, 0x02, 0xbf, 0xce,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfa, 0xff, 0xfa, 0xff,
        0xff, 0x11, 0x6c, 0x07, 0x00, 0x7c, 0x00, 0x00, 0xfe, 0xff, 0xff, 0x0f,
        0x01, 0x00, 0x88, 0x88, 0x88, 0x00, 0x00, 0x46, 0x05, 0x70, 0x00, 0x00,
        0x00, 0x00, 0x3b, 0x17, 0x51, 0x51, 0x52, 0x53, 0x54, 0x73, 0x74, 0x75,
        0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81,
        0x00, 0x82, 0x80, 0xdd, 0x07, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00,
    ];
    let expected = Ieee80211Elements(vec![
        Ieee80211Element::Ssid(Nl80211Ssid::new(b"nlcap-hidden").unwrap()),
        Ieee80211Element::SupportedRatesAndSelectors(
            [2, 4, 11, 22, 12, 18, 24, 36]
                .map(Ieee80211RateAndSelector::Rate)
                .to_vec(),
        ),
        Ieee80211Element::ExtendedSupportedRatesAndSelectors(
            [48, 72, 96, 108]
                .map(Ieee80211RateAndSelector::Rate)
                .to_vec(),
        ),
        Ieee80211Element::PowerCapability(
            Ieee80211ElementPowerCapability::new(0, 20),
        ),
        Ieee80211Element::Rsn(Ieee80211ElementRsn {
            version: 1,
            group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
            pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128],
            akm_suites: vec![Ieee80211AkmSuite::Psk],
            rsn_capabilities: Some(
                Ieee80211RsnCapabilities::PtksaReplayCount2
                    | Ieee80211RsnCapabilities::PtksaReplayCount4,
            ),
            pmkids: Vec::new(),
            group_mgmt_cipher: None,
        }),
        Ieee80211Element::HtCapability(Ieee80211ElementHtCap::new(
            Ieee80211HtCaps::SupWidth2040
                | Ieee80211HtCaps::SmPsDynamic
                | Ieee80211HtCaps::SmPsReserve
                | Ieee80211HtCaps::HtGreenfield
                | Ieee80211HtCaps::Sgi20
                | Ieee80211HtCaps::Sgi40
                | Ieee80211HtCaps::TxStbc
                | Ieee80211HtCaps::RxStbc1
                | Ieee80211HtCaps::RxStbc2
                | Ieee80211HtCaps::Dssscck40,
            Ieee80211HtAMpduPara {
                max_len_exponent: 3,
                min_space: 6,
            },
            Ieee80211HtMcsInfo {
                rx_mask: [0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0],
                rx_highest: 0,
                tx_params: Ieee80211HtTxParameter {
                    mcs_set_defined: true,
                    tx_rx_mcs_set_not_equal: false,
                    max_spatial_streams: 0,
                    unequal_modulation_supported: false,
                },
            },
            Ieee80211HtExtendedCap {
                pco: false,
                pco_trans_time: 0,
                mcs_feedback: 0,
                support_ht_control: false,
                rd_responder: false,
            },
            Ieee80211HtTransmitBeamformingCaps::empty(),
            Ieee80211HtAselCaps::empty(),
        )),
        Ieee80211Element::ExtendedCapability(Ieee80211ExtendedCapability(
            raw[86..96].to_vec(),
        )),
        Ieee80211Element::HeCapability(Ieee80211ElementHeCap::new(
            Ieee80211HeMacCapInfo([0x01, 0x78, 0xc8, 0x1a, 0x40, 0x00]),
            Ieee80211HePhyCapInfo([
                0x02, 0xbf, 0xce, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00,
            ]),
            Ieee80211HeMcsNssSupp {
                rx_mcs_80: 0xfffa,
                tx_mcs_80: 0xfffa,
                rx_mcs_160: 0,
                tx_mcs_160: 0,
                rx_mcs_80p80: 0,
                tx_mcs_80p80: 0,
            },
            None,
        )),
        // EHT Capabilities
        Ieee80211Element::EhtCapability(Ieee80211ElementEhtCap::new(
            Ieee80211EhtMacCapInfo([0x07, 0x00]),
            Ieee80211EhtPhyCapInfo([
                0x7c, 0x00, 0x00, 0xfe, 0xff, 0xff, 0x0f, 0x01, 0x00,
            ]),
            Ieee80211EhtMcsNssSupp::Bw80(Ieee80211EhtMcsNssSuppBw {
                rx_tx_mcs9_max_nss: 0x88,
                rx_tx_mcs11_max_nss: 0x88,
                rx_tx_mcs13_max_nss: 0x88,
            }),
            Some(Ieee80211EhtPpeThres(vec![0x00, 0x00])),
        )),
        Ieee80211Element::RmEnabledCapabilities(
            Ieee80211ElementRmEnabledCapabilities::new(
                Ieee80211RmEnabledCapabilities::BeaconPassiveMeasurement
                    | Ieee80211RmEnabledCapabilities::BeaconActiveMeasurement
                    | Ieee80211RmEnabledCapabilities::BeaconTableMeasurement,
            ),
        ),
        captured_supported_operating_classes(),
        Ieee80211Element::Vendor(raw[173..180].to_vec()),
    ]);
    assert_eq!(Ieee80211Elements::parse(&raw).unwrap(), expected);
    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);

    // The HT Capabilities element has a 26-octet prefix.
    check_capability_extension(&expected.0[5]);
    assert_eq!(
        Ieee80211Element::HtCapability(
            Ieee80211ElementHtCap::parse(&raw[58..84]).unwrap()
        ),
        expected.0[5]
    );
    assert!(Ieee80211ElementHtCap::parse(&raw[58..83]).is_err());

    // Ieee80211ElementHeCap leaves out the Element ID Extension field that
    // starts the body of the HE Capabilities element.
    assert_eq!(
        Ieee80211Element::HeCapability(
            Ieee80211ElementHeCap::parse(&raw[99..120]).unwrap()
        ),
        expected.0[7]
    );

    // Once its HE PHY Capabilities Information field announces 160 MHz or
    // 80+80 MHz, the HE Capabilities element misses the HE-MCS maps of that
    // channel width.
    for bit in [3, 4] {
        let mut he_cap = raw[99..120].to_vec();
        he_cap[6] |= 1 << bit;
        assert!(Ieee80211ElementHeCap::parse(&he_cap).is_err());
    }

    check_eht_sender_role(&raw[96..120], &raw[120..139], &raw[139..146]);
}

fn check_eht_sender_role(he: &[u8], eht: &[u8], following: &[u8]) {
    use Ieee80211SenderRole::{Ap, NonApSta};

    // Clear the captured HE channel width bits. The three-octet EHT map
    // followed by two PPE octets now fits an AP but not a 20 MHz-only STA.
    let mut he = he.to_vec();
    he[9] = 0;
    let phy = Ieee80211ElementHeCap::parse(&he[3..]).unwrap().phy_caps;
    let ap =
        Ieee80211ElementEhtCap::parse_with_param(&eht[3..], (phy, Ap)).unwrap();
    assert!(matches!(ap.mcs_nss_set, Ieee80211EhtMcsNssSupp::Bw80(_)));
    let bytes = [he.as_slice(), eht].concat();
    assert_eq!(
        Ieee80211Elements::parse(&bytes).unwrap().0[1],
        Ieee80211Element::EhtCapability(ap)
    );
    assert!(Ieee80211Elements::parse_with_param(&bytes, NonApSta).is_err());
    assert!(Ieee80211ElementEhtCap::parse(&eht[3..eht.len() - 1]).is_err());

    let mut eht = eht.to_vec();
    let fourth = eht.len() - 2;
    eht.insert(fourth, eht[fourth - 1]);
    eht[1] += 1;
    let sta =
        Ieee80211ElementEhtCap::parse_with_param(&eht[3..], (phy, NonApSta))
            .unwrap();
    assert!(matches!(
        sta.mcs_nss_set,
        Ieee80211EhtMcsNssSupp::Only20Mhz(_)
    ));
    assert_eq!(Ieee80211ElementEhtCap::parse(&eht[3..]).unwrap(), sta);
    assert!(
        Ieee80211ElementEhtCap::parse_with_param(&eht[3..], (phy, Ap)).is_err()
    );

    // The fourth map octet can also start a three-octet PPE field
    // (NSS_PE=1, one RU). Either interpretation consumes the entire IE.
    eht[fourth] = 0x11;
    let opaque =
        Ieee80211Element::Other(ELEMENT_ID_EXTENSION, eht[2..].to_vec());
    assert_eq!(Ieee80211Element::parse(&eht).unwrap(), opaque);
    let bytes = [he.as_slice(), &eht, following].concat();
    let elements = Ieee80211Elements::parse(&bytes).unwrap();
    assert_eq!(elements.0[1], opaque);
    assert_eq!(elements.0[2], Ieee80211Element::parse(following).unwrap());
    let mut emitted = Vec::new();
    elements.emit(&mut emitted).unwrap();
    assert_eq!(emitted, bytes);
    for (sender, ppe_len) in [(Ap, 3), (NonApSta, 2)] {
        let parsed =
            Ieee80211Elements::parse_with_param(&bytes, sender).unwrap();
        let Ieee80211Element::EhtCapability(cap) = &parsed.0[1] else {
            panic!("expected EHT capabilities");
        };
        assert_eq!(cap.ppe_thresholds.as_ref().unwrap().0.len(), ppe_len);
        emitted.clear();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, bytes);
    }
}

// The NL80211_ATTR_REQ_IE of the NL80211_CMD_ASSOCIATE event of a WPA2-PSK
// station joining an 80 MHz VHT BSS on channel 36, captured on an `nlmon`
// interface while hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim
// radios of Linux 7.3: the elements of its Association Request frame, among
// them the VHT Capabilities element and an HE Capabilities element carrying
// the HE-MCS maps of 160 MHz and 80+80 MHz.
#[test]
fn test_vht_association_vht_he_ies() {
    let raw = vec![
        0x00, 0x09, 0x6e, 0x6c, 0x63, 0x61, 0x70, 0x2d, 0x76, 0x68, 0x74, 0x01,
        0x08, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c, 0x30, 0x14, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00, 0x2d, 0x1a, 0xfe, 0x13, 0x1b,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f,
        0x0a, 0x04, 0x00, 0x4a, 0x02, 0x01, 0x40, 0x00, 0x40, 0x00, 0x01, 0xbf,
        0x0c, 0xfa, 0x04, 0x80, 0x03, 0xaa, 0xaa, 0x00, 0x00, 0xaa, 0xaa, 0x00,
        0x00, 0xff, 0x1e, 0x23, 0x01, 0x78, 0xc8, 0x1a, 0x40, 0x00, 0x1c, 0xbf,
        0xce, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfa, 0xff, 0xfa,
        0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0x3b, 0x17, 0x80,
        0x51, 0x52, 0x53, 0x54, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
        0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x00, 0x82, 0x80, 0xdd, 0x07,
        0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00,
    ];
    let elements = Ieee80211Elements::parse(&raw).unwrap();
    assert_eq!(elements.0.len(), 9);
    assert_eq!(
        elements.0[5],
        Ieee80211Element::VhtCapability(Ieee80211ElementVhtCap::new(
            Ieee80211VhtCapInfo::MaxMpduLength11454
                | Ieee80211VhtCapInfo::SuppChanWidth160With80plus80mhz
                | Ieee80211VhtCapInfo::Rxldpc
                | Ieee80211VhtCapInfo::ShortGi80
                | Ieee80211VhtCapInfo::ShortGi160
                | Ieee80211VhtCapInfo::TxStbc
                | Ieee80211VhtCapInfo::Rxstbc4
                | Ieee80211VhtCapInfo::MaxAMpduLengthExponentMask,
            Ieee80211VhtMcsInfo {
                rx_mcs_map: 0xaaaa,
                rx_highest: 0,
                tx_mcs_map: 0xaaaa,
                tx_highest: 0,
            }
        ))
    );
    assert_eq!(
        elements.0[6],
        Ieee80211Element::HeCapability(Ieee80211ElementHeCap::new(
            Ieee80211HeMacCapInfo([0x01, 0x78, 0xc8, 0x1a, 0x40, 0x00,]),
            Ieee80211HePhyCapInfo([
                0x1c, 0xbf, 0xce, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00,
            ]),
            Ieee80211HeMcsNssSupp {
                rx_mcs_80: 0xfffa,
                tx_mcs_80: 0xfffa,
                rx_mcs_160: 0xfffa,
                tx_mcs_160: 0xfffa,
                rx_mcs_80p80: 0xfffa,
                tx_mcs_80p80: 0xfffa,
            },
            None
        ))
    );
    let mut buffer = Vec::new();
    elements.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);

    // The VHT Capabilities element has a 12-octet prefix.
    check_capability_extension(&elements.0[5]);
    assert!(Ieee80211ElementVhtCap::parse(&raw[85..96]).is_err());
}
