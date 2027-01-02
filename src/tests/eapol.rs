// SPDX-License-Identifier: MIT

// The EAPOL PDUs of NL80211_CMD_CONTROL_PORT_FRAME events, captured on an
// `nlmon` interface while hostapd 2.12 and wpa_supplicant 2.12 ran on
// mac80211_hwsim radios of Linux 7.3. hostapd sends EAPOL Protocol
// Version 2, wpa_supplicant Protocol Version 1.

use netlink_packet_core::{Emitable, Parseable, ParseableParametrized};

use crate::{
    Ieee80211EapolEapFrame, Ieee80211EapolFrame,
    Ieee80211EapolKeyDescriptorVersion, Ieee80211EapolKeyFrame,
    Ieee80211EapolKeyInfoFlags, Ieee80211EapolLogoffFrame, Ieee80211Element,
    Ieee80211KeyData, Ieee80211KeyDataElement,
};

fn emit(frame: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    frame.emit(&mut buf).unwrap();
    buf
}

// Message 2 of the 4-way handshake of a WPA2-PSK association: the SNonce
// and the RSNE of the STA, under a 16-octet Key MIC.
#[test]
fn test_parse_eapol_key_message_2() {
    let raw = vec![
        0x01, 0x03, 0x00, 0x75, 0x02, 0x01, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x32, 0xe5, 0xfc, 0xef, 0x75, 0x1b, 0x6c,
        0x6d, 0x79, 0x39, 0xbc, 0x24, 0x1f, 0x5c, 0x0c, 0x52, 0x1e, 0xd1, 0x4c,
        0x84, 0x8c, 0xca, 0x05, 0x4f, 0x02, 0xd8, 0xc9, 0xba, 0x6a, 0xa0, 0xeb,
        0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42, 0x60, 0xae,
        0x45, 0xcc, 0x0f, 0xb0, 0x37, 0x4d, 0xb4, 0x47, 0x05, 0xb0, 0x51, 0xf1,
        0xf1, 0x00, 0x16, 0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c,
        0x00,
    ];
    let mut expected = Ieee80211EapolKeyFrame::new();
    expected.protocol_version = 1;
    expected.descriptor_version =
        Ieee80211EapolKeyDescriptorVersion::HmacSha1AesKeyWrap;
    expected.key_info = Ieee80211EapolKeyInfoFlags::Pairwise
        | Ieee80211EapolKeyInfoFlags::KeyMicPresent;
    expected.replay_counter = 1;
    expected.key_nonce = raw[17..49].try_into().unwrap();
    expected.key_mic = raw[81..97].to_vec();
    expected.key_data = raw[99..].to_vec();
    assert_eq!(Ieee80211EapolKeyFrame::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);
    assert!(matches!(
        Ieee80211KeyData::parse(&expected.key_data)
            .unwrap()
            .0
            .as_slice(),
        [Ieee80211KeyDataElement::Element(Ieee80211Element::Rsn(_))]
    ));
    let frame = Ieee80211EapolFrame::parse(&raw).unwrap();
    assert_eq!(frame, Ieee80211EapolFrame::Key(expected));
    assert_eq!(emit(&frame), raw);
}

// Message 3 of that 4-way handshake: the ANonce, and the RSNE of the AP and
// the GTK in the encrypted Key Data.
#[test]
fn test_parse_eapol_key_message_3() {
    let raw = vec![
        0x02, 0x03, 0x00, 0x97, 0x02, 0x13, 0xca, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x35, 0x88, 0x74, 0xfb, 0x79, 0x35, 0xe4,
        0xae, 0xbc, 0x0c, 0x67, 0x57, 0x11, 0xe4, 0xec, 0xb7, 0xc5, 0xb1, 0xe3,
        0x91, 0x0e, 0xe0, 0x3d, 0xb4, 0x77, 0xef, 0xd9, 0x85, 0xc7, 0xc0, 0x64,
        0xc6, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x47, 0xd1, 0xd3,
        0x40, 0xf7, 0x12, 0x3f, 0x83, 0x40, 0x68, 0x66, 0x15, 0x70, 0xb3, 0xdd,
        0x25, 0x00, 0x38, 0x60, 0x20, 0xdc, 0x38, 0xd3, 0x56, 0x97, 0x5d, 0x11,
        0x54, 0x66, 0x6c, 0x7c, 0x41, 0xbb, 0xac, 0x00, 0xd7, 0x08, 0x15, 0xbf,
        0x6b, 0x36, 0x69, 0x58, 0x4c, 0xc0, 0x21, 0x42, 0xfa, 0x4f, 0x8e, 0x80,
        0x85, 0x85, 0x78, 0x5a, 0x34, 0xfb, 0xf7, 0xc9, 0x40, 0x7a, 0x36, 0x70,
        0x65, 0x72, 0x7c, 0xb1, 0xc4, 0x6e, 0xfa, 0x8d, 0x19, 0x47, 0xef,
    ];
    let mut expected = Ieee80211EapolKeyFrame::new();
    expected.descriptor_version =
        Ieee80211EapolKeyDescriptorVersion::HmacSha1AesKeyWrap;
    expected.key_info = Ieee80211EapolKeyInfoFlags::Pairwise
        | Ieee80211EapolKeyInfoFlags::Install
        | Ieee80211EapolKeyInfoFlags::KeyAck
        | Ieee80211EapolKeyInfoFlags::KeyMicPresent
        | Ieee80211EapolKeyInfoFlags::Secure
        | Ieee80211EapolKeyInfoFlags::EncryptedKeyData;
    expected.key_length = 16;
    expected.replay_counter = 2;
    expected.key_nonce = raw[17..49].try_into().unwrap();
    expected.key_mic = raw[81..97].to_vec();
    expected.key_data = raw[99..].to_vec();
    assert_eq!(Ieee80211EapolKeyFrame::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);
}

// Message 4 of that 4-way handshake, which has no Key Data.
#[test]
fn test_parse_eapol_key_message_4() {
    let raw = vec![
        0x01, 0x03, 0x00, 0x5f, 0x02, 0x03, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x33, 0xfc,
        0xf3, 0x81, 0xa9, 0x3d, 0x13, 0xe1, 0x8c, 0xaf, 0xcf, 0x35, 0xff, 0x0c,
        0xbf, 0x00, 0x00,
    ];
    let mut expected = Ieee80211EapolKeyFrame::new();
    expected.protocol_version = 1;
    expected.descriptor_version =
        Ieee80211EapolKeyDescriptorVersion::HmacSha1AesKeyWrap;
    expected.key_info = Ieee80211EapolKeyInfoFlags::Pairwise
        | Ieee80211EapolKeyInfoFlags::KeyMicPresent
        | Ieee80211EapolKeyInfoFlags::Secure;
    expected.replay_counter = 2;
    expected.key_mic = raw[81..97].to_vec();
    let mut frame = Ieee80211EapolKeyFrame::parse(&raw).unwrap();
    assert_eq!(frame, expected);
    assert_eq!(emit(&frame), raw);

    // The Key MIC is computed over the PDU with a zero Key MIC.
    frame.key_mic = vec![0; 16];
    let mut zeroed = raw.clone();
    zeroed[81..97].fill(0);
    assert_eq!(emit(&frame), zeroed);

    // The octets after the Packet Body field are not part of the PDU, but
    // the Packet Body field ends with the Key Data field.
    let mut padded = raw.clone();
    padded.extend_from_slice(&[0; 4]);
    assert_eq!(Ieee80211EapolKeyFrame::parse(&padded).unwrap(), expected);
    padded[3] += 4;
    assert!(Ieee80211EapolKeyFrame::parse(&padded).is_err());
    assert!(Ieee80211EapolKeyFrame::parse(&raw[..raw.len() - 1]).is_err());
    assert!(Ieee80211EapolKeyFrame::parse(&raw[..4]).is_err());
}

// Message 2 of the 4-way handshake of an SAE-EXT-KEY association using
// group 20, whose Key MIC field is 24 octets long: the SNonce, and the RSNE
// and RSNXE of the STA.
#[test]
fn test_parse_eapol_key_24_octet_mic() {
    let raw = vec![
        0x01, 0x03, 0x00, 0x86, 0x02, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x66, 0xa0, 0x8f, 0x6f, 0xd9, 0xf5,
        0x05, 0x0f, 0xeb, 0xb8, 0xf8, 0x4a, 0xfe, 0x48, 0x1d, 0xad, 0x90, 0x94,
        0x05, 0x22, 0x76, 0x00, 0xa2, 0xd4, 0x16, 0x5d, 0x7f, 0x19, 0xce, 0x55,
        0xf9, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd5, 0xf1, 0x29,
        0x92, 0x38, 0x92, 0x9c, 0x9f, 0x03, 0xa7, 0x39, 0xca, 0xdb, 0x78, 0xd0,
        0x26, 0xd9, 0xbb, 0xd5, 0xa4, 0x19, 0x90, 0x18, 0xa3, 0x00, 0x1f, 0x30,
        0x1a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac,
        0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x18, 0xcc, 0x00, 0x00, 0x00, 0x00,
        0x0f, 0xac, 0x06, 0xf4, 0x01, 0x20,
    ];
    let mut expected = Ieee80211EapolKeyFrame::new();
    expected.protocol_version = 1;
    expected.descriptor_version =
        Ieee80211EapolKeyDescriptorVersion::AkmDefined;
    expected.key_info = Ieee80211EapolKeyInfoFlags::Pairwise
        | Ieee80211EapolKeyInfoFlags::KeyMicPresent;
    expected.replay_counter = 1;
    expected.key_nonce = raw[17..49].try_into().unwrap();
    expected.key_mic = raw[81..105].to_vec();
    expected.key_data = raw[107..].to_vec();
    assert_eq!(Ieee80211EapolKeyFrame::parse(&raw).unwrap(), expected);
    assert_eq!(
        Ieee80211EapolKeyFrame::parse_with_param(&raw, 24).unwrap(),
        expected
    );
    assert_eq!(emit(&expected), raw);
    assert!(Ieee80211EapolKeyFrame::parse_with_param(&raw, 16).is_err());
    assert!(Ieee80211EapolKeyFrame::parse_with_param(&raw, 32).is_err());
    assert!(Ieee80211EapolKeyFrame::parse_with_param(&raw, usize::MAX).is_err());
    assert!(Ieee80211EapolKeyFrame::parse_with_param(&raw, 20).is_err());
    assert_eq!(
        Ieee80211EapolFrame::parse(&raw).unwrap(),
        Ieee80211EapolFrame::Key(expected)
    );
}

// Message 4 of the 4-way handshake of an SAE-EXT-KEY association using
// group 21, whose Key MIC field is 32 octets long.
#[test]
fn test_parse_eapol_key_32_octet_mic() {
    let raw = vec![
        0x01, 0x03, 0x00, 0x6f, 0x02, 0x03, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd0, 0xe6, 0x37,
        0xd3, 0xba, 0x93, 0x60, 0x71, 0x90, 0xb1, 0x56, 0x57, 0x06, 0x64, 0x31,
        0xe2, 0xca, 0xb3, 0x70, 0x70, 0x47, 0x7c, 0x23, 0xca, 0x94, 0x76, 0xf6,
        0x8e, 0x68, 0x28, 0x09, 0x65, 0x00, 0x00,
    ];
    let mut expected = Ieee80211EapolKeyFrame::new();
    expected.protocol_version = 1;
    expected.descriptor_version =
        Ieee80211EapolKeyDescriptorVersion::AkmDefined;
    expected.key_info = Ieee80211EapolKeyInfoFlags::Pairwise
        | Ieee80211EapolKeyInfoFlags::KeyMicPresent
        | Ieee80211EapolKeyInfoFlags::Secure;
    expected.replay_counter = 2;
    expected.key_mic = raw[81..113].to_vec();
    assert_eq!(Ieee80211EapolKeyFrame::parse(&raw).unwrap(), expected);
    assert_eq!(
        Ieee80211EapolKeyFrame::parse_with_param(&raw, 32).unwrap(),
        expected
    );
    assert_eq!(emit(&expected), raw);
    assert!(Ieee80211EapolKeyFrame::parse_with_param(&raw, 24).is_err());
}

// Message 1 of the 4-way handshake of the FT initial mobility domain
// association of an FT-PSK STA, whose Key Descriptor Version is 3: the
// ANonce, without a Key MIC.
#[test]
fn test_parse_eapol_key_ft_message_1() {
    let raw = vec![
        0x02, 0x03, 0x00, 0x5f, 0x02, 0x00, 0x8b, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x8a, 0x64, 0x9a, 0x9b, 0xcc, 0xed, 0x1d,
        0x70, 0x1f, 0x93, 0x6a, 0x7f, 0x3f, 0x2d, 0xe2, 0xe6, 0x56, 0xfc, 0xec,
        0x25, 0x3f, 0x9e, 0x00, 0x2c, 0xcf, 0x5e, 0xe4, 0x62, 0xf1, 0x59, 0x5f,
        0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    let mut expected = Ieee80211EapolKeyFrame::new();
    expected.descriptor_version =
        Ieee80211EapolKeyDescriptorVersion::AesCmacAesKeyWrap;
    expected.key_info = Ieee80211EapolKeyInfoFlags::Pairwise
        | Ieee80211EapolKeyInfoFlags::KeyAck;
    expected.key_length = 16;
    expected.replay_counter = 1;
    expected.key_nonce = raw[17..49].try_into().unwrap();
    // FT-PSK carries a zero-filled 16-octet Key MIC before Key Data Length.
    assert_eq!(Ieee80211EapolKeyFrame::parse(&raw).unwrap(), expected);
    assert_eq!(
        Ieee80211EapolKeyFrame::parse_with_param(&raw, 16).unwrap(),
        expected
    );
    assert_eq!(emit(&expected), raw);

    // Reserved bits are kept, but no flag may take a Key Descriptor Version
    // bit.
    let mut frame = expected.clone();
    frame.key_info |= Ieee80211EapolKeyInfoFlags::from_bits_retain(1 << 13);
    assert_eq!(Ieee80211EapolKeyFrame::parse(&emit(&frame)).unwrap(), frame);
    let mut frame = expected.clone();
    frame.key_info |= Ieee80211EapolKeyInfoFlags::from_bits_retain(1);
    assert!(frame.emit(&mut Vec::new()).is_err());
    let mut frame = expected;
    frame.descriptor_version = Ieee80211EapolKeyDescriptorVersion::Other(8);
    assert!(frame.emit(&mut Vec::new()).is_err());
}

// Message 1 of the 4-way handshake of an FT-SAE initial mobility domain
// association, captured from an MT7925E station. No MIC size exactly fits
// the 40 zero octets after the fixed Key Descriptor. Without AKM context
// retain the zero-length fallback; with it, keep the 16-octet FT-SAE field.
#[test]
fn test_parse_eapol_key_ft_sae_message_1_with_driver_padding() {
    let mut raw = vec![
        0x02, 0x03, 0x00, 0x75, 0x02, 0x00, 0x88, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    raw.extend_from_slice(&[
        0x02, 0x26, 0x6c, 0xbe, 0x1a, 0x31, 0xfc, 0x0d, 0x04, 0xe0, 0xd3, 0x6b,
        0xcb, 0x61, 0xd9, 0xb4, 0x2a, 0x05, 0xbc, 0xb7, 0x05, 0xea, 0xd3, 0xf4,
        0x8a, 0x50, 0x77, 0xa0, 0x38, 0xec, 0xd5, 0x12,
    ]);
    raw.extend_from_slice(&[0; 72]);
    assert_eq!(raw.len(), 121);

    let mut expected = Ieee80211EapolKeyFrame::new();
    expected.descriptor_version =
        Ieee80211EapolKeyDescriptorVersion::AkmDefined;
    expected.key_info = Ieee80211EapolKeyInfoFlags::Pairwise
        | Ieee80211EapolKeyInfoFlags::KeyAck;
    expected.key_length = 16;
    expected.replay_counter = 1;
    expected.key_nonce = raw[17..49].try_into().unwrap();
    expected.key_mic.clear();

    assert_eq!(Ieee80211EapolKeyFrame::parse(&raw).unwrap(), expected);
    assert_eq!(
        Ieee80211EapolKeyFrame::parse_with_param(&raw, 0).unwrap(),
        expected
    );
    assert_eq!(
        Ieee80211EapolFrame::parse(&raw).unwrap(),
        Ieee80211EapolFrame::Key(expected.clone())
    );
    let mut canonical = raw[..83].to_vec();
    canonical[2..4].copy_from_slice(&79_u16.to_be_bytes());
    assert_eq!(emit(&expected), canonical);

    expected.key_mic = vec![0; 16];
    assert_eq!(
        Ieee80211EapolKeyFrame::parse_with_param(&raw, 16).unwrap(),
        expected
    );
    let mut canonical = raw[..99].to_vec();
    canonical[2..4].copy_from_slice(&95_u16.to_be_bytes());
    assert_eq!(emit(&expected), canonical);
}

// A no-MIC Message 1 with a non-empty Key Data field must keep only the
// declared Key Data and ignore subsequent driver padding.
#[test]
fn test_parse_eapol_key_without_mic_keeps_declared_key_data() {
    let mut expected = Ieee80211EapolKeyFrame::new();
    expected.descriptor_version =
        Ieee80211EapolKeyDescriptorVersion::AkmDefined;
    expected.key_info = Ieee80211EapolKeyInfoFlags::Pairwise
        | Ieee80211EapolKeyInfoFlags::KeyAck;
    expected.key_length = 16;
    expected.replay_counter = 7;
    expected.key_nonce = [0x33; 32];
    expected.key_data = vec![
        0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00,
    ];
    for len in [0, 16, 24, 32] {
        expected.key_mic = vec![0; len];
        let canonical = emit(&expected);
        let mut padded = canonical.clone();
        padded.extend_from_slice(&[0; 40]);
        let mut driver_padded = padded.clone();
        let body_len = (driver_padded.len() - 4) as u16;
        driver_padded[2..4].copy_from_slice(&body_len.to_be_bytes());

        for bytes in [&canonical, &padded, &driver_padded] {
            assert_eq!(
                Ieee80211EapolKeyFrame::parse_with_param(bytes, len).unwrap(),
                expected
            );
            let frame = Ieee80211EapolFrame::parse(bytes).unwrap();
            assert_eq!(frame, Ieee80211EapolFrame::Key(expected.clone()));
            assert_eq!(emit(&frame), canonical);
        }
    }
}

#[test]
fn test_eapol_key_mic_must_match_flags() {
    let mut frame = Ieee80211EapolKeyFrame::new();
    let mut nonzero = emit(&frame);
    nonzero[81] = 1;
    assert!(Ieee80211EapolKeyFrame::parse_with_param(&nonzero, 16).is_err());
    frame.key_mic[0] = 1;
    assert!(frame.emit(&mut Vec::new()).is_err());
    for len in [1, 15, 20, 33] {
        frame.key_mic = vec![0; len];
        assert!(frame.emit(&mut Vec::new()).is_err());
        frame.key_info = Ieee80211EapolKeyInfoFlags::KeyMicPresent;
        assert!(frame.emit(&mut Vec::new()).is_err());
        frame.key_info = Ieee80211EapolKeyInfoFlags::empty();
    }
    frame.key_mic.clear();
    let mut missing = emit(&frame);
    missing[5] |= 1;
    assert!(Ieee80211EapolKeyFrame::parse(&missing).is_err());
    assert!(Ieee80211EapolKeyFrame::parse_with_param(&missing, 0).is_err());
    frame.key_info = Ieee80211EapolKeyInfoFlags::KeyMicPresent;
    assert!(frame.emit(&mut Vec::new()).is_err());
}

// The EAP-Request/Identity of the internal EAP server of hostapd, which
// starts the EAP-PSK authentication of a WPA2-Enterprise association.
#[test]
fn test_parse_eapol_eap_request_identity() {
    let raw = vec![0x02, 0x00, 0x00, 0x05, 0x01, 0xec, 0x00, 0x05, 0x01];
    let expected = Ieee80211EapolEapFrame::new(raw[4..].to_vec());
    assert_eq!(Ieee80211EapolEapFrame::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);
    let frame = Ieee80211EapolFrame::parse(&raw).unwrap();
    assert_eq!(frame, Ieee80211EapolFrame::Eap(expected));
    assert_eq!(emit(&frame), raw);
    assert!(Ieee80211EapolEapFrame::parse(&raw[..8]).is_err());
    assert_eq!(
        Ieee80211EapolFrame::parse(&raw[..8]).unwrap(),
        Ieee80211EapolFrame::Other(raw[..8].to_vec())
    );
    assert!(Ieee80211EapolKeyFrame::parse(&raw).is_err());

    let mut opaque = raw;
    opaque[0] = u8::MAX; // Unknown EAPOL version.
    opaque[4] = u8::MAX; // Unknown EAP code.
    opaque[6..8].copy_from_slice(&u16::MAX.to_be_bytes());
    let frame = Ieee80211EapolEapFrame::parse(&opaque).unwrap();
    assert_eq!(frame.payload, opaque[4..]);
    assert_eq!(emit(&frame), opaque);
}

// The EAP-Response/Identity of wpa_supplicant to that request.
#[test]
fn test_parse_eapol_eap_response_identity() {
    let raw = vec![
        0x01, 0x00, 0x00, 0x16, 0x02, 0xec, 0x00, 0x16, 0x01, 0x6e, 0x6c, 0x63,
        0x61, 0x70, 0x40, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63,
        0x6f, 0x6d,
    ];
    let mut expected = Ieee80211EapolEapFrame::new(raw[4..].to_vec());
    expected.protocol_version = 1;
    assert_eq!(Ieee80211EapolEapFrame::parse(&raw).unwrap(), expected);
    assert_eq!(emit(&expected), raw);
    assert!(expected.payload.ends_with(b"nlcap@example.com"));
}

// The EAPOL-Logoff that wpa_supplicant sends on `wpa_cli logoff` after
// that WPA2-Enterprise association.
#[test]
fn test_parse_eapol_logoff() {
    let raw = vec![0x01, 0x02, 0x00, 0x00];
    let frame = Ieee80211EapolFrame::parse(&raw).unwrap();
    assert_eq!(
        frame,
        Ieee80211EapolFrame::Logoff(Ieee80211EapolLogoffFrame {
            protocol_version: 1,
        })
    );
    assert_eq!(emit(&frame), raw);
    assert!(Ieee80211EapolFrame::parse(&raw[..3]).is_err());
}
