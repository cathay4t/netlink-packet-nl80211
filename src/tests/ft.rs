// SPDX-License-Identifier: MIT

// FT-PSK over-the-air roam between two hostapd APs of mobility domain a1b2,
// captured on an `nlmon` interface while hostapd 2.12 and wpa_supplicant
// 2.12 ran on mac80211_hwsim radios of Linux 7.3. The station associated
// with AP1 (R1KH-ID 02:00:00:00:00:01) and roamed to AP2 (R1KH-ID
// 02:00:00:00:00:02); the R0KH-ID is "ap1.nlcap.example".

use netlink_packet_core::{Emitable, Parseable, ParseableParametrized};

use crate::{
    Ieee80211AkmSuite, Ieee80211Element, Ieee80211ElementFastBssTransition,
    Ieee80211ElementMobilityDomain, Ieee80211Elements, Ieee80211FtCapabilities,
    Ieee80211FtGtkSubelement, Ieee80211FtMgmtKeySubelement,
    Ieee80211FtMicLength, Ieee80211FtSubelement, Ieee80211KeyData,
    Ieee80211KeyDataElement,
};

const R0KH_ID: &[u8] = b"ap1.nlcap.example";

fn emit(value: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    value.emit(&mut buf).unwrap();
    buf
}

fn mobility_domain() -> Ieee80211Element {
    Ieee80211Element::MobilityDomain(Ieee80211ElementMobilityDomain::new(
        0xb2a1,
        Ieee80211FtCapabilities::empty(),
    ))
}

// The NL80211_ATTR_IE of the AUTHENTICATE request for the FT
// Authentication frame to AP2: the RSNE with PMKR0Name, the MDE and an FTE
// with the SNonce and the R0KH-ID.
#[test]
fn test_ft_authenticate_ies() {
    let mut raw = vec![
        0x30, 0x2a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x80, 0x00, 0x01, 0x00,
        0x3f, 0x28, 0xf2, 0xca, 0x54, 0x7f, 0xa7, 0xcd, 0xef, 0x81, 0x64, 0xec,
        0xdd, 0x62, 0x83, 0x74, 0x00, 0x0f, 0xac, 0x06, 0x36, 0x03, 0xa1, 0xb2,
        0x00, 0x37, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0xed, 0xc7, 0x5a, 0x02, 0xcd, 0x26,
        0xc4, 0x9c, 0xef, 0x85, 0x2a, 0xfa, 0xd8, 0xb9, 0xd7, 0xd2, 0x66, 0x5f,
        0xf4, 0xcb, 0x97, 0x15, 0x05, 0x6f, 0x0a, 0x3b, 0x78, 0xc4, 0xd7, 0x5c,
        0xfd, 0x03, 0x11, 0x61, 0x70, 0x31, 0x2e, 0x6e, 0x6c, 0x63, 0x61, 0x70,
        0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    ];
    let mut fte = Ieee80211ElementFastBssTransition::new();
    fte.snonce.copy_from_slice(&raw[101..133]);
    fte.subelements = vec![Ieee80211FtSubelement::R0khId(R0KH_ID.to_vec())];
    let expected = Ieee80211Elements(vec![
        Ieee80211Element::parse(&raw[..44]).unwrap(),
        mobility_domain(),
        Ieee80211Element::FastBssTransition(fte),
    ]);
    assert_eq!(Ieee80211Elements::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);

    // The MDE body is exactly 3 octets.
    assert!(Ieee80211ElementMobilityDomain::parse(&raw[46..48]).is_err());
    assert!(Ieee80211ElementMobilityDomain::parse(&raw[46..50]).is_err());

    // A reserved MIC Length subfield is an error, unless the AKM ties the
    // MIC field to a single size.
    raw[51] = 3 << 1;
    let body = &raw[51..];
    assert!(Ieee80211ElementFastBssTransition::parse(body).is_err());
    assert!(Ieee80211ElementFastBssTransition::parse_with_param(
        body,
        Ieee80211AkmSuite::FtSaeGroupDependentHash
    )
    .is_err());
    let fte = Ieee80211ElementFastBssTransition::parse_with_param(
        body,
        Ieee80211AkmSuite::FtPsk,
    )
    .unwrap();
    assert_eq!(fte.mic_length, Ieee80211FtMicLength::Other(3));
    assert_eq!(fte.mic, vec![0; 16]);
    assert_eq!(emit(&fte), body);
    // The FT-PSK AKM of the RSNE gives the size of the MIC field.
    let elements = Ieee80211Elements::parse(&raw).unwrap();
    assert_eq!(elements.0[2], Ieee80211Element::FastBssTransition(fte));
    assert_eq!(emit(&elements), raw);
}

// The NL80211_ATTR_RESP_IE of the CONNECT event that ended the roam: the
// RSNE with PMKR1Name, the MDE and an FTE with the MIC, both nonces, the
// key holder IDs and the GTK, IGTK and BIGTK of AP2 wrapped with the KEK.
#[test]
fn test_ft_reassoc_resp_ies() {
    let mut raw = vec![
        0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x32, 0x04,
        0x30, 0x48, 0x60, 0x6c, 0x30, 0x26, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
        0x80, 0x00, 0x01, 0x00, 0x72, 0xae, 0x19, 0x6c, 0x20, 0x21, 0x03, 0x96,
        0xd0, 0xb7, 0xec, 0x3e, 0x0e, 0x87, 0x6a, 0xdd, 0x36, 0x03, 0xa1, 0xb2,
        0x00, 0x37, 0xd8, 0x00, 0x03, 0x95, 0xef, 0xbb, 0x38, 0xa8, 0x69, 0x89,
        0x01, 0x93, 0xcd, 0x04, 0xdb, 0x14, 0x3f, 0xa0, 0x77, 0xe0, 0x7d, 0x21,
        0x33, 0x0d, 0xf5, 0x8f, 0x67, 0x45, 0x6c, 0x32, 0xd0, 0xf8, 0x4d, 0x61,
        0x37, 0xc7, 0x6f, 0x67, 0x32, 0xe0, 0xbf, 0x18, 0x4b, 0x7c, 0x65, 0xfe,
        0x93, 0x4b, 0x80, 0x48, 0xcd, 0x1a, 0xed, 0xc7, 0x5a, 0x02, 0xcd, 0x26,
        0xc4, 0x9c, 0xef, 0x85, 0x2a, 0xfa, 0xd8, 0xb9, 0xd7, 0xd2, 0x66, 0x5f,
        0xf4, 0xcb, 0x97, 0x15, 0x05, 0x6f, 0x0a, 0x3b, 0x78, 0xc4, 0xd7, 0x5c,
        0xfd, 0x01, 0x06, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0x11, 0x61,
        0x70, 0x31, 0x2e, 0x6e, 0x6c, 0x63, 0x61, 0x70, 0x2e, 0x65, 0x78, 0x61,
        0x6d, 0x70, 0x6c, 0x65, 0x02, 0x23, 0x01, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x89, 0xa7, 0x20, 0x86, 0xeb, 0x12, 0xfe,
        0x81, 0x6a, 0x67, 0xcf, 0x46, 0xd5, 0x37, 0x76, 0x7d, 0x93, 0xe3, 0x22,
        0xdd, 0xc9, 0x31, 0x48, 0x31, 0x04, 0x21, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x10, 0xbc, 0xb7, 0xa1, 0xe1, 0x15, 0x6c, 0xce, 0xe0,
        0xa3, 0x2a, 0xe4, 0xd9, 0xd5, 0xa0, 0x5a, 0xe3, 0xb5, 0x3d, 0x1f, 0xe4,
        0x4b, 0xd8, 0xf8, 0x69, 0x06, 0x21, 0x06, 0x00, 0x28, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x10, 0x73, 0x53, 0x08, 0xa1, 0x64, 0xdc, 0x84, 0xf8, 0xdc,
        0x1f, 0x1d, 0x8a, 0x5c, 0x61, 0xb8, 0x4a, 0x60, 0xd3, 0x19, 0xd3, 0xf8,
        0xa5, 0x6d, 0x98, 0x7f, 0x0b, 0x04, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x40, 0x00, 0x00, 0x10, 0x5a, 0x03, 0x24, 0x01, 0x00,
    ];
    let fte = Ieee80211ElementFastBssTransition {
        rsnxe_used: false,
        mic_length: Ieee80211FtMicLength::Octets16,
        element_count: 3,
        mic: raw[65..81].to_vec(),
        anonce: raw[81..113].try_into().unwrap(),
        snonce: raw[113..145].try_into().unwrap(),
        subelements: vec![
            Ieee80211FtSubelement::R1khId([0x02, 0, 0, 0, 0, 0x02]),
            Ieee80211FtSubelement::R0khId(R0KH_ID.to_vec()),
            Ieee80211FtSubelement::Gtk(Ieee80211FtGtkSubelement::new(
                1,
                16,
                [0; 8],
                raw[185..209].to_vec(),
            )),
            Ieee80211FtSubelement::Igtk(Ieee80211FtMgmtKeySubelement::new(
                4,
                [0; 6],
                16,
                raw[220..244].to_vec(),
            )),
            Ieee80211FtSubelement::Bigtk(Ieee80211FtMgmtKeySubelement::new(
                6,
                [0x28, 0, 0, 0, 0, 0],
                16,
                raw[255..279].to_vec(),
            )),
        ],
    };
    let elements = Ieee80211Elements::parse(&raw).unwrap();
    assert_eq!(elements.0.len(), 7);
    assert_eq!(elements.0[3], mobility_domain());
    assert_eq!(
        elements.0[4],
        Ieee80211Element::FastBssTransition(fte.clone())
    );
    assert_eq!(emit(&elements), raw);
    assert_eq!(
        Ieee80211FtSubelement::parse(&raw[172..209]).unwrap(),
        fte.subelements[2]
    );
    assert_eq!(emit(&fte.subelements[2]), raw[172..209]);
    check_ft_akm_inference(&raw, &elements);

    // Complete GTK, IGTK and BIGTK subelements with reserved bits, an
    // identifier of the wrong type, or a mismatched Key Length.
    for (range, offset, value) in [
        (172..209, 2, 4),
        (172..209, 3, 1),
        (172..209, 4, 0),
        (172..209, 4, 17),
        (209..244, 2, 6),
        (209..244, 10, 32),
        (244..279, 2, 5),
        (244..279, 3, 1),
    ] {
        let mut bytes = raw[range].to_vec();
        bytes[offset] = value;
        let parsed = Ieee80211FtSubelement::parse(&bytes).unwrap();
        assert_eq!(
            parsed,
            Ieee80211FtSubelement::Other(bytes[0], bytes[2..].to_vec())
        );
        assert_eq!(emit(&parsed), bytes);
    }

    // An FTE too short for its MIC and nonces, or whose last subelement is
    // truncated, is an error.
    let body = raw[63..279].to_vec();
    assert!(Ieee80211ElementFastBssTransition::parse(&body[..81]).is_err());
    assert!(Ieee80211ElementFastBssTransition::parse(&body[..215]).is_err());

    // A subelement whose length does not match its format is kept as
    // Other: an R1KH-ID of 5 octets and a GTK subelement of 10 octets.
    let mut short_r1kh_id = body.clone();
    short_r1kh_id[83] = 5;
    short_r1kh_id.remove(89);
    let mut short_gtk = body[..121].to_vec();
    short_gtk[110] = 10;
    for (body, subelements) in [
        (
            short_r1kh_id,
            [
                vec![Ieee80211FtSubelement::Other(1, vec![0x02, 0, 0, 0, 0])],
                fte.subelements[1..].to_vec(),
            ]
            .concat(),
        ),
        (
            short_gtk,
            [
                fte.subelements[..2].to_vec(),
                vec![Ieee80211FtSubelement::Other(2, body[111..121].to_vec())],
            ]
            .concat(),
        ),
    ] {
        let parsed = Ieee80211ElementFastBssTransition::parse(&body).unwrap();
        assert_eq!(parsed.subelements, subelements);
        assert_eq!(emit(&parsed), body);
    }

    fn check_ft_akm_inference(raw: &[u8], elements: &Ieee80211Elements) {
        use Ieee80211AkmSuite::{FtPsk, FtPskSha384, FtSae};

        let Ieee80211Element::Rsn(mut rsn) = elements.0[2].clone() else {
            panic!("expected RSNE");
        };
        for suites in
            [vec![FtPsk], vec![FtPsk, FtSae], vec![FtPsk, FtPskSha384]]
        {
            rsn.akm_suites = suites.clone();
            let mut bytes = emit(&Ieee80211Element::Rsn(rsn.clone()));
            bytes.extend_from_slice(&raw[56..279]);

            let inferred = if suites.contains(&FtPskSha384) {
                Ieee80211Element::Other(55, raw[63..279].to_vec())
            } else {
                elements.0[4].clone()
            };
            let ies = Ieee80211Elements::parse(&bytes).unwrap();
            let keys = Ieee80211KeyData::parse(&bytes).unwrap();
            assert_eq!(ies.0[2], inferred);
            assert_eq!(keys.0[2], Ieee80211KeyDataElement::Element(inferred));
            assert_eq!(emit(&ies), bytes);
            assert_eq!(emit(&keys), bytes);

            // Both offsets happen to parse: an extra 8 MIC octets consume
            // exactly the size of the first (R1KH-ID) subelement.
            for (akm, start) in [(FtPsk, 81), (FtPskSha384, 89)] {
                let ies =
                    Ieee80211Elements::parse_with_param(&bytes, akm).unwrap();
                let keys =
                    Ieee80211KeyData::parse_with_param(&bytes, akm).unwrap();
                let Ieee80211Element::FastBssTransition(fte) = &ies.0[2] else {
                    panic!("expected FTE");
                };
                assert_eq!(fte.mic, raw[65..start]);
                assert_eq!(fte.anonce, raw[start..start + 32]);
                assert_eq!(fte.snonce, raw[start + 32..start + 64]);
                assert_eq!(
                    keys.0[2],
                    Ieee80211KeyDataElement::Element(ies.0[2].clone())
                );
                assert_eq!(emit(&ies), bytes);
                assert_eq!(emit(&keys), bytes);
            }
        }
    }

    // The MIC Length subfield says 24 octets, but the FT-PSK AKM of the
    // RSNE ties the MIC field to 16 octets.
    raw[63] = 1 << 1;
    let mut fte_24 = fte.clone();
    fte_24.mic_length = Ieee80211FtMicLength::Octets24;
    let elements = Ieee80211Elements::parse(&raw).unwrap();
    assert_eq!(
        elements.0[4],
        Ieee80211Element::FastBssTransition(fte_24.clone())
    );
    assert_eq!(emit(&elements), raw);
    let body = &raw[63..279];
    assert_eq!(
        Ieee80211ElementFastBssTransition::parse_with_param(
            body,
            Ieee80211AkmSuite::FtPsk
        )
        .unwrap(),
        fte_24
    );
    // Without the AKM, the MIC Length subfield gives the size of the MIC
    // field.
    let parsed = Ieee80211ElementFastBssTransition::parse(body).unwrap();
    assert_eq!(parsed.mic, raw[65..89]);
    assert_eq!(parsed.subelements, fte.subelements[1..]);
    assert_eq!(emit(&parsed), body);
}

// Message 2 of the FT 4-way handshake of the initial mobility domain
// association with AP1: the RSNE with PMKR1Name, the MDE and an FTE with
// the key holder IDs, a zero MIC and zero nonces.
#[test]
fn test_ft_key_data_message_2() {
    let mut raw = vec![
        0x30, 0x2a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x80, 0x00, 0x01, 0x00,
        0x98, 0x87, 0x6d, 0xe1, 0xf4, 0xfd, 0x42, 0x23, 0x93, 0x5e, 0xda, 0x0e,
        0x31, 0xe4, 0x8c, 0xb3, 0x00, 0x0f, 0xac, 0x06, 0x36, 0x03, 0xa1, 0xb2,
        0x00, 0x37, 0x6d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x06, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x11, 0x61,
        0x70, 0x31, 0x2e, 0x6e, 0x6c, 0x63, 0x61, 0x70, 0x2e, 0x65, 0x78, 0x61,
        0x6d, 0x70, 0x6c, 0x65,
    ];
    let mut fte = Ieee80211ElementFastBssTransition::new();
    fte.subelements = vec![
        Ieee80211FtSubelement::R1khId([0x02, 0, 0, 0, 0, 0x01]),
        Ieee80211FtSubelement::R0khId(R0KH_ID.to_vec()),
    ];
    let mut expected = Ieee80211KeyData(vec![
        Ieee80211KeyDataElement::Element(
            Ieee80211Element::parse(&raw[..44]).unwrap(),
        ),
        Ieee80211KeyDataElement::Element(mobility_domain()),
        Ieee80211KeyDataElement::Element(Ieee80211Element::FastBssTransition(
            fte.clone(),
        )),
    ]);
    assert_eq!(Ieee80211KeyData::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);

    // The FT-PSK AKM of the RSNE gives the size of the MIC field.
    raw[51] = 1 << 1;
    fte.mic_length = Ieee80211FtMicLength::Octets24;
    expected.0[2] = Ieee80211KeyDataElement::Element(
        Ieee80211Element::FastBssTransition(fte),
    );
    assert_eq!(Ieee80211KeyData::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);
}

#[test]
fn test_ft_subelement_limits() {
    for len in [0, 1, 48, 49] {
        let id = vec![b'a'; len];
        let typed = Ieee80211FtSubelement::R0khId(id.clone());
        let opaque = Ieee80211FtSubelement::Other(3, id);
        let bytes = emit(&opaque);
        let parsed = Ieee80211FtSubelement::parse(&bytes).unwrap();
        if matches!(len, 1 | 48) {
            assert_eq!(parsed, typed);
        } else {
            assert_eq!(parsed, opaque);
            assert!(typed.emit(&mut Vec::new()).is_err());
        }
        assert_eq!(emit(&parsed), bytes);
    }

    for (len, wrapped_len) in [(13, 24), (16, 24), (17, 32), (32, 40)] {
        let wrapped = vec![0; wrapped_len];
        for key_id in 0..=7 {
            let key = if key_id < 4 {
                Ieee80211FtSubelement::Gtk(Ieee80211FtGtkSubelement::new(
                    key_id,
                    len,
                    [0; 8],
                    wrapped.clone(),
                ))
            } else {
                let key = Ieee80211FtMgmtKeySubelement::new(
                    key_id.into(),
                    [0; 6],
                    len,
                    wrapped.clone(),
                );
                if key_id < 6 {
                    Ieee80211FtSubelement::Igtk(key)
                } else {
                    Ieee80211FtSubelement::Bigtk(key)
                }
            };
            let bytes = emit(&key);
            assert_eq!(Ieee80211FtSubelement::parse(&bytes).unwrap(), key);
            assert!(Ieee80211FtSubelement::parse(&bytes[..bytes.len() - 1])
                .is_err());
        }
    }
}

#[test]
fn test_ft_emit_invalid() {
    let mut buf = Vec::new();
    let mut fte = Ieee80211ElementFastBssTransition::new();
    fte.mic_length = Ieee80211FtMicLength::Other(8);
    assert!(fte.emit(&mut buf).is_err());
    assert!(buf.is_empty());
    fte.mic_length = Ieee80211FtMicLength::Octets16;
    fte.mic.pop();
    assert!(fte.emit(&mut buf).is_err());

    for subelement in [
        Ieee80211FtSubelement::Gtk(Ieee80211FtGtkSubelement::new(
            4,
            16,
            [0; 8],
            vec![0; 24],
        )),
        Ieee80211FtSubelement::Gtk(Ieee80211FtGtkSubelement::new(
            1,
            16,
            [0; 8],
            vec![0; 25],
        )),
        Ieee80211FtSubelement::Igtk(Ieee80211FtMgmtKeySubelement::new(
            6,
            [0; 6],
            16,
            vec![0; 24],
        )),
        Ieee80211FtSubelement::Bigtk(Ieee80211FtMgmtKeySubelement::new(
            5,
            [0; 6],
            16,
            vec![0; 24],
        )),
        Ieee80211FtSubelement::Bigtk(Ieee80211FtMgmtKeySubelement::new(
            7,
            [0; 6],
            33,
            vec![0; 48],
        )),
        Ieee80211FtSubelement::R0khId(vec![0; 256]),
    ] {
        let mut fte = Ieee80211ElementFastBssTransition::new();
        fte.subelements.push(subelement);
        assert!(fte.emit(&mut buf).is_err());
        assert!(buf.is_empty());
    }
}
