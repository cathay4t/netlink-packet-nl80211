// SPDX-License-Identifier: MIT

// EAPOL-Key Key Data fields captured on an `nlmon` interface while hostapd
// 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of Linux 7.3.
// The Key Data of Message 3 and of the group key handshake is encrypted:
// those vectors are the Key Data decrypted with the PTK of the captured
// 4-way handshake.

use netlink_packet_core::{Emitable, Parseable};

use crate::{
    Ieee80211Element, Ieee80211GtkKde, Ieee80211KeyData,
    Ieee80211KeyDataElement, Ieee80211MgmtKeyKde, Ieee80211Oci, Ieee80211Pmkid,
    Ieee80211TransitionDisable,
};

fn emit(key_data: &Ieee80211KeyData) -> Vec<u8> {
    let mut buf = Vec::new();
    key_data.emit(&mut buf).unwrap();
    buf
}

// Message 3 of a PTK rekey by an AP with Extended Key ID, PMF, beacon
// protection, OCV and Transition Disable: the AP selected pairwise Key ID 1
// and the BIPN of the BIGTK is not zero.
#[test]
fn test_key_data_message_3() {
    let raw = vec![
        0x30, 0x18, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x02, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x0f, 0xac, 0x08,
        0x80, 0x60, 0xdd, 0x06, 0x00, 0x0f, 0xac, 0x0a, 0x01, 0x00, 0xdd, 0x16,
        0x00, 0x0f, 0xac, 0x01, 0x01, 0x00, 0x7d, 0x7f, 0xff, 0xdc, 0x9f, 0xab,
        0xa3, 0xc2, 0x9a, 0xed, 0x97, 0x3b, 0x9d, 0x5a, 0xad, 0x2a, 0xdd, 0x1c,
        0x00, 0x0f, 0xac, 0x09, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x44, 0x6e, 0x9d, 0x92, 0x9f, 0x1f, 0x33, 0xea, 0xe2, 0xd8, 0x0b, 0x49,
        0xc2, 0x1b, 0xeb, 0x8a, 0xdd, 0x1c, 0x00, 0x0f, 0xac, 0x0e, 0x06, 0x00,
        0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf4, 0x09, 0x1b, 0xd9, 0xf8, 0xaa,
        0xea, 0x28, 0x12, 0xc3, 0xd8, 0x37, 0x66, 0xb2, 0x1d, 0xca, 0xdd, 0x07,
        0x00, 0x0f, 0xac, 0x0d, 0x51, 0x06, 0x00, 0xdd, 0x05, 0x50, 0x6f, 0x9a,
        0x20, 0x01, 0xdd, 0x00,
    ];
    let expected = Ieee80211KeyData(vec![
        Ieee80211KeyDataElement::Element(
            Ieee80211Element::parse(&raw[..26]).unwrap(),
        ),
        Ieee80211KeyDataElement::KeyId(1),
        Ieee80211KeyDataElement::Gtk(Ieee80211GtkKde::new(
            1,
            raw[42..58].to_vec(),
        )),
        Ieee80211KeyDataElement::Igtk(Ieee80211MgmtKeyKde::new(
            4,
            [0; 6],
            raw[72..88].to_vec(),
        )),
        Ieee80211KeyDataElement::Bigtk(Ieee80211MgmtKeyKde::new(
            6,
            [0x1b, 0, 0, 0, 0, 0],
            raw[102..118].to_vec(),
        )),
        Ieee80211KeyDataElement::Oci(Ieee80211Oci::new(81, 6, 0)),
        Ieee80211KeyDataElement::TransitionDisable(
            Ieee80211TransitionDisable::Wpa3Personal,
        ),
    ]);
    assert!(matches!(
        expected.0[0],
        Ieee80211KeyDataElement::Element(Ieee80211Element::Rsn(_))
    ));
    assert_eq!(Ieee80211KeyData::parse(&raw).unwrap(), expected);
    // The trailing 0xdd 0x00 is the padding added before the AES key wrap.
    assert_eq!(emit(&expected), raw[..raw.len() - 2]);

    // Shorten the GTK without truncating its KDE. Only the preceding
    // CCMP-128 RSNE tells us that it must be 16 octets.
    let mut short = raw[..57].to_vec();
    assert!(Ieee80211KeyData::parse(&short).is_err());
    short[35] -= 1;
    let parsed = Ieee80211KeyData::parse(&short).unwrap();
    assert_eq!(
        parsed.0[2],
        Ieee80211KeyDataElement::Element(Ieee80211Element::Vendor(
            short[36..].to_vec()
        ))
    );
    assert_eq!(emit(&parsed), short);
    let standalone = Ieee80211KeyDataElement::parse(&short[34..]).unwrap();
    assert!(matches!(standalone, Ieee80211KeyDataElement::Gtk(_)));
    let invalid = Ieee80211KeyData(vec![expected.0[0].clone(), standalone]);
    let mut buf = Vec::new();
    assert!(invalid.emit(&mut buf).is_err());
    assert!(buf.is_empty());
}

#[test]
fn test_gtk_and_pairwise_key_id_fields() {
    let key_id =
        emit(&Ieee80211KeyData(vec![Ieee80211KeyDataElement::KeyId(1)]));
    let gtk = emit(&Ieee80211KeyData(vec![Ieee80211KeyDataElement::Gtk(
        Ieee80211GtkKde::new(3, vec![0; 16]),
    )]));
    for bytes in [&key_id, &gtk] {
        let parsed = Ieee80211KeyData::parse(bytes).unwrap();
        assert!(!matches!(parsed.0[0], Ieee80211KeyDataElement::Element(_)));
        assert_eq!(emit(&parsed), *bytes);
    }

    for (original, fields) in [
        (&key_id, &[2, 0][..]),
        (&key_id, &[3, 0]),
        (&key_id, &[4, 0]),
        (&key_id, &[1, 1]),
        (&key_id, &[1]),
        (&key_id, &[1, 0, 0]),
        (&gtk, &[3, 0]),
        (&gtk, &[4, 0, 1]),
        (&gtk, &[3, 1, 1]),
    ] {
        let mut bytes = original[..6].to_vec();
        bytes.extend_from_slice(fields);
        bytes[1] = (bytes.len() - 2) as u8;
        let parsed = Ieee80211KeyData::parse(&bytes).unwrap();
        assert_eq!(
            parsed.0,
            [Ieee80211KeyDataElement::Element(Ieee80211Element::Vendor(
                bytes[2..].to_vec()
            ))]
        );
        assert_eq!(emit(&parsed), bytes);
    }
}

#[test]
fn test_transition_disable_bitmap_lengths() {
    let flags = Ieee80211TransitionDisable::Wpa3Personal
        | Ieee80211TransitionDisable::from_bits_retain(0x80);
    let short =
        Ieee80211KeyData(vec![Ieee80211KeyDataElement::TransitionDisable(
            flags,
        )]);
    let mut extended = emit(&short);
    assert_eq!(Ieee80211KeyData::parse(&extended).unwrap(), short);
    extended[1] += 2;
    extended.extend_from_slice(&[0x40, 0]);
    let parsed = Ieee80211KeyData::parse(&extended).unwrap();
    assert_eq!(
        parsed.0,
        [Ieee80211KeyDataElement::TransitionDisableExtended(
            flags,
            vec![0x40, 0],
        )]
    );
    assert_eq!(emit(&parsed), extended);

    let mut empty = emit(&short);
    empty.pop();
    empty[1] -= 1;
    let parsed = Ieee80211KeyData::parse(&empty).unwrap();
    assert!(matches!(
        parsed.0.as_slice(),
        [Ieee80211KeyDataElement::Element(Ieee80211Element::Vendor(
            _
        ))]
    ));
    assert_eq!(emit(&parsed), empty);
}

// Message 1 of the group key handshake, padded with 0xdd 0x00 0x00.
#[test]
fn test_key_data_group_message_1() {
    let raw = vec![
        0xdd, 0x16, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00, 0x7d, 0x7f, 0xff, 0xdc,
        0x9f, 0xab, 0xa3, 0xc2, 0x9a, 0xed, 0x97, 0x3b, 0x9d, 0x5a, 0xad, 0x2a,
        0xdd, 0x1c, 0x00, 0x0f, 0xac, 0x09, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x44, 0x6e, 0x9d, 0x92, 0x9f, 0x1f, 0x33, 0xea, 0xe2, 0xd8,
        0x0b, 0x49, 0xc2, 0x1b, 0xeb, 0x8a, 0xdd, 0x1c, 0x00, 0x0f, 0xac, 0x0e,
        0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf4, 0x09, 0x1b, 0xd9,
        0xf8, 0xaa, 0xea, 0x28, 0x12, 0xc3, 0xd8, 0x37, 0x66, 0xb2, 0x1d, 0xca,
        0xdd, 0x07, 0x00, 0x0f, 0xac, 0x0d, 0x51, 0x06, 0x00, 0xdd, 0x00, 0x00,
    ];
    let expected = Ieee80211KeyData(vec![
        Ieee80211KeyDataElement::Gtk(Ieee80211GtkKde::new(
            1,
            raw[8..24].to_vec(),
        )),
        Ieee80211KeyDataElement::Igtk(Ieee80211MgmtKeyKde::new(
            4,
            [0; 6],
            raw[38..54].to_vec(),
        )),
        Ieee80211KeyDataElement::Bigtk(Ieee80211MgmtKeyKde::new(
            6,
            [0; 6],
            raw[68..84].to_vec(),
        )),
        Ieee80211KeyDataElement::Oci(Ieee80211Oci::new(81, 6, 0)),
    ]);
    assert_eq!(Ieee80211KeyData::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw[..raw.len() - 3]);
}

// Message 2 of the 4-way handshake: the RSNE and the OCI KDE of the STA.
#[test]
fn test_key_data_message_2_oci() {
    let raw = vec![
        0x30, 0x1a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x80, 0x60, 0x00, 0x00,
        0x00, 0x0f, 0xac, 0x06, 0xdd, 0x07, 0x00, 0x0f, 0xac, 0x0d, 0x51, 0x06,
        0x00,
    ];
    let expected = Ieee80211KeyData(vec![
        Ieee80211KeyDataElement::Element(
            Ieee80211Element::parse(&raw[..28]).unwrap(),
        ),
        Ieee80211KeyDataElement::Oci(Ieee80211Oci::new(81, 6, 0)),
    ]);
    assert_eq!(Ieee80211KeyData::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);

    // A truncated element is an error.
    assert!(Ieee80211KeyData::parse(&raw[..raw.len() - 1]).is_err());

    // An OCI KDE one octet longer than its format, and a KDE of an unknown
    // type, are kept as vendor specific elements.
    let mut long_oci = raw.clone();
    long_oci[29] += 1;
    long_oci.push(0);
    let mut unknown = raw.clone();
    unknown[33] = 0x7f;
    for raw in [long_oci, unknown] {
        let key_data = Ieee80211KeyData::parse(&raw).unwrap();
        assert_eq!(
            key_data.0[1],
            Ieee80211KeyDataElement::Element(Ieee80211Element::Vendor(
                raw[30..].to_vec()
            ))
        );
        assert_eq!(emit(&key_data), raw);
    }
}

// Message 1 of the 4-way handshake after SAE: the PMKID holds the octets
// 0xdd 0x00, which are not padding.
#[test]
fn test_key_data_message_1_pmkid() {
    let raw = vec![
        0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04, 0xc6, 0x1d, 0xa0, 0xc5, 0x64, 0xfb,
        0xe5, 0x32, 0x05, 0xda, 0x01, 0xdd, 0x00, 0xb1, 0x5d, 0x45,
    ];
    let mut pmkid = [0u8; 16];
    pmkid.copy_from_slice(&raw[6..]);
    let expected = Ieee80211KeyData(vec![Ieee80211KeyDataElement::Pmkid(
        Ieee80211Pmkid(pmkid),
    )]);
    assert_eq!(Ieee80211KeyData::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);
}

// Message 1 of the 4-way handshake of a multi-link association: the PMKID
// and the MLD MAC address of the AP.
#[test]
fn test_key_data_message_1_mld_mac_address() {
    let raw = vec![
        0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04, 0x51, 0xb9, 0x75, 0xda, 0x7d, 0xf4,
        0xe9, 0x38, 0xc0, 0xab, 0xf2, 0xb6, 0xcc, 0x58, 0x95, 0x5d, 0xdd, 0x0a,
        0x00, 0x0f, 0xac, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut pmkid = [0u8; 16];
    pmkid.copy_from_slice(&raw[6..22]);
    let expected = Ieee80211KeyData(vec![
        Ieee80211KeyDataElement::Pmkid(Ieee80211Pmkid(pmkid)),
        Ieee80211KeyDataElement::MacAddress([0x02, 0, 0, 0, 0, 0]),
    ]);
    assert_eq!(Ieee80211KeyData::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);
}

#[test]
fn test_key_data_emit_invalid() {
    for key_data in [
        Ieee80211KeyDataElement::KeyId(2),
        Ieee80211KeyDataElement::KeyId(3),
        Ieee80211KeyDataElement::KeyId(4),
        Ieee80211KeyDataElement::Gtk(Ieee80211GtkKde::new(1, Vec::new())),
        Ieee80211KeyDataElement::Gtk(Ieee80211GtkKde::new(4, vec![0; 16])),
        Ieee80211KeyDataElement::Gtk(Ieee80211GtkKde::new(1, vec![0; 250])),
    ] {
        let mut buf = Vec::new();
        assert!(key_data.emit(&mut buf).is_err());
        assert!(buf.is_empty());
    }
}

#[test]
fn test_oci_from_freq() {
    assert_eq!(
        Ieee80211Oci::from_freq(2412),
        Some(Ieee80211Oci::new(81, 1, 0))
    );
    assert_eq!(
        Ieee80211Oci::from_freq(2462),
        Some(Ieee80211Oci::new(81, 11, 0))
    );
    assert_eq!(
        Ieee80211Oci::from_freq(5180),
        Some(Ieee80211Oci::new(115, 36, 0))
    );
    assert_eq!(
        Ieee80211Oci::from_freq(5220),
        Some(Ieee80211Oci::new(115, 44, 0))
    );
    assert_eq!(
        Ieee80211Oci::from_freq(5500),
        Some(Ieee80211Oci::new(121, 100, 0))
    );
    assert_eq!(
        Ieee80211Oci::from_freq(5745),
        Some(Ieee80211Oci::new(125, 149, 0))
    );
    assert_eq!(Ieee80211Oci::from_freq(2410), None);
    assert_eq!(Ieee80211Oci::from_freq(5000), None);
    assert_eq!(Ieee80211Oci::from_freq(5955), None);
    assert_eq!(Ieee80211Oci::from_freq(6475), None);
    assert_eq!(Ieee80211Oci::from_freq(6555), None);
}

#[test]
fn test_oci_matches_freq() {
    assert!(Ieee80211Oci::new(81, 1, 0).matches_freq(2412));
    assert!(!Ieee80211Oci::new(81, 6, 0).matches_freq(2412));
    assert!(Ieee80211Oci::new(115, 36, 0).matches_freq(5180));
    assert!(Ieee80211Oci::new(116, 36, 0).matches_freq(5180));
    assert!(Ieee80211Oci::new(131, 1, 0).matches_freq(5955));
    assert!(!Ieee80211Oci::new(81, 1, 0).matches_freq(5180));
    assert!(!Ieee80211Oci::new(81, 36, 0).matches_freq(5180));
    assert!(!Ieee80211Oci::new(131, 1, 0).matches_freq(2412));
    assert!(!Ieee80211Oci::new(115, 100, 0).matches_freq(5500));
}

#[test]
fn test_oci_parse_length() {
    assert_eq!(
        Ieee80211Oci::parse(&[81, 6, 0]).unwrap(),
        Ieee80211Oci::new(81, 6, 0)
    );
    assert!(Ieee80211Oci::parse(&[81, 6]).is_err());
    assert!(Ieee80211Oci::parse(&[81, 6, 0, 0]).is_err());
}
