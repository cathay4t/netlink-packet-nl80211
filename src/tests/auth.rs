// SPDX-License-Identifier: MIT

// Authentication frames of hostapd, captured on an `nlmon` interface while
// hostapd 2.12 and wpa_supplicant 2.12 ran on mac80211_hwsim radios of
// Linux 7.3: the NL80211_ATTR_FRAME of the NL80211_CMD_AUTHENTICATE events
// delivering them to wpa_supplicant.

use netlink_packet_core::{Emitable, EncodeErrorKind, Parseable};

use crate::{
    Ieee80211AuthAlgorithm, Ieee80211AuthFrame, Ieee80211AuthFrameEppke,
    Ieee80211AuthFrameFastBssTransition, Ieee80211AuthFrameFilsPublicKey,
    Ieee80211AuthFrameFilsSharedKey, Ieee80211AuthFrameFilsSharedKeyPfs,
    Ieee80211AuthFrameIeee8021x, Ieee80211AuthFrameLeap,
    Ieee80211AuthFrameOpenSystem, Ieee80211AuthFrameOther,
    Ieee80211AuthFramePasn, Ieee80211AuthFrameSae, Ieee80211AuthFrameSharedKey,
    Ieee80211AuthFrameVendorSpecific, Ieee80211FrameTypeMgmt,
    Ieee80211MgmtHeader, Ieee80211StatusCode,
};

const AP: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
const STA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];

fn emit(frame: &impl Emitable) -> Vec<u8> {
    let mut buf = Vec::new();
    frame.emit(&mut buf).unwrap();
    buf
}

#[test]
fn test_parse_open_system_auth() {
    let raw = vec![
        0xb0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];
    let frame = Ieee80211AuthFrame::parse(&raw).unwrap();
    let Ieee80211AuthFrame::OpenSystem(open) = &frame else {
        panic!("unexpected variant: {frame:?}");
    };
    assert_eq!(frame.header(), &open.header);
    assert_eq!(open.header.subtype, Ieee80211FrameTypeMgmt::Auth);
    assert!(open.header.flags.is_empty());
    assert_eq!(open.header.duration, 0x013a);
    assert_eq!(open.header.da, STA);
    assert_eq!(open.header.sa, AP);
    assert_eq!(open.header.bssid, AP);
    assert_eq!(open.header.seq_ctrl, 0x0020);
    assert_eq!(open.header.sta_mac(), Some(STA));
    assert_eq!(open.transaction, 2);
    assert_eq!(open.status_code, Ieee80211StatusCode::Success);
    assert!(open.body().is_empty());
    assert_eq!(emit(&frame), raw);

    assert!(Ieee80211AuthFrameSae::parse(&raw).is_err());
    assert!(Ieee80211AuthFrame::parse(&raw[..raw.len() - 1]).is_err());

    // Ieee80211AuthFrameOther takes the frames of any algorithm.
    let other = Ieee80211AuthFrameOther::new(
        Ieee80211AuthAlgorithm::OpenSystem,
        open.header,
        2,
        Ieee80211StatusCode::Success,
        Vec::new(),
    );
    assert_eq!(Ieee80211AuthFrameOther::parse(&raw).unwrap(), other);
    assert_eq!(emit(&other), raw);

    assert_eq!(Ieee80211MgmtHeader::parse(&raw).unwrap(), open.header);
    assert_eq!(emit(&open.header), raw[..24]);
    assert!(Ieee80211MgmtHeader::parse(&raw[..23]).is_err());

    let mut deauth = open.clone();
    deauth.header.subtype = Ieee80211FrameTypeMgmt::Deauth;
    let mut buf = Vec::new();
    let err = deauth.emit(&mut buf).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
    assert!(buf.is_empty());
}

// SAE commit using hash-to-element: finite cyclic group 19, then the
// scalar and the element.
#[test]
fn test_auth_algorithm_numbers_and_variants() {
    type Build = fn(
        Ieee80211MgmtHeader,
        u16,
        Ieee80211StatusCode,
        Vec<u8>,
    ) -> Ieee80211AuthFrame;
    let header_raw = [
        0xb0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
    ];
    let header = Ieee80211MgmtHeader::parse(&header_raw).unwrap();
    let cases: [(u16, Ieee80211AuthAlgorithm, Build); 13] = [
        (0, Ieee80211AuthAlgorithm::OpenSystem, |h, t, s, p| {
            Ieee80211AuthFrame::OpenSystem(Ieee80211AuthFrameOpenSystem::new(
                h, t, s, p,
            ))
        }),
        (1, Ieee80211AuthAlgorithm::SharedKey, |h, t, s, p| {
            Ieee80211AuthFrame::SharedKey(Ieee80211AuthFrameSharedKey::new(
                h, t, s, p,
            ))
        }),
        (
            2,
            Ieee80211AuthAlgorithm::FastBssTransition,
            |h, t, s, p| {
                Ieee80211AuthFrame::FastBssTransition(
                    Ieee80211AuthFrameFastBssTransition::new(h, t, s, p),
                )
            },
        ),
        (3, Ieee80211AuthAlgorithm::Sae, |h, t, s, p| {
            Ieee80211AuthFrame::Sae(Ieee80211AuthFrameSae::new(h, t, s, p))
        }),
        (4, Ieee80211AuthAlgorithm::FilsSharedKey, |h, t, s, p| {
            Ieee80211AuthFrame::FilsSharedKey(
                Ieee80211AuthFrameFilsSharedKey::new(h, t, s, p),
            )
        }),
        (5, Ieee80211AuthAlgorithm::FilsSharedKeyPfs, |h, t, s, p| {
            Ieee80211AuthFrame::FilsSharedKeyPfs(
                Ieee80211AuthFrameFilsSharedKeyPfs::new(h, t, s, p),
            )
        }),
        (6, Ieee80211AuthAlgorithm::FilsPublicKey, |h, t, s, p| {
            Ieee80211AuthFrame::FilsPublicKey(
                Ieee80211AuthFrameFilsPublicKey::new(h, t, s, p),
            )
        }),
        (7, Ieee80211AuthAlgorithm::Pasn, |h, t, s, p| {
            Ieee80211AuthFrame::Pasn(Ieee80211AuthFramePasn::new(h, t, s, p))
        }),
        (8, Ieee80211AuthAlgorithm::Ieee8021x, |h, t, s, p| {
            Ieee80211AuthFrame::Ieee8021x(Ieee80211AuthFrameIeee8021x::new(
                h, t, s, p,
            ))
        }),
        (9, Ieee80211AuthAlgorithm::Eppke, |h, t, s, p| {
            Ieee80211AuthFrame::Eppke(Ieee80211AuthFrameEppke::new(h, t, s, p))
        }),
        (128, Ieee80211AuthAlgorithm::Leap, |h, t, s, p| {
            Ieee80211AuthFrame::Leap(Ieee80211AuthFrameLeap::new(h, t, s, p))
        }),
        (
            65_535,
            Ieee80211AuthAlgorithm::VendorSpecific,
            |h, t, s, p| {
                Ieee80211AuthFrame::VendorSpecific(
                    Ieee80211AuthFrameVendorSpecific::new(h, t, s, p),
                )
            },
        ),
        (10, Ieee80211AuthAlgorithm::Other(10), |h, t, s, p| {
            Ieee80211AuthFrame::Other(Ieee80211AuthFrameOther::new(
                Ieee80211AuthAlgorithm::Other(10),
                h,
                t,
                s,
                p,
            ))
        }),
    ];
    for (number, algorithm, build) in cases {
        assert_eq!(Ieee80211AuthAlgorithm::from(number), algorithm);
        assert_eq!(u16::from(algorithm), number);
        let mut raw = header_raw.to_vec();
        raw.extend_from_slice(&number.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&[0xde, 0xad]);
        let parsed = Ieee80211AuthFrame::parse(&raw).unwrap();
        assert_eq!(parsed.algorithm(), algorithm);
        let expected =
            build(header, 1, Ieee80211StatusCode::Success, vec![0xde, 0xad]);
        assert_eq!(parsed, expected);
        assert_eq!(emit(&parsed), raw);
        assert_eq!(emit(&expected), raw);
    }
}

#[test]
fn test_parse_sae_commit() {
    let raw = vec![
        0xb0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
        0x03, 0x00, 0x01, 0x00, 0x7e, 0x00, 0x13, 0x00, 0x20, 0xeb, 0xe8, 0x69,
        0xff, 0x30, 0x20, 0xfe, 0x57, 0x51, 0x1b, 0xb2, 0x1b, 0xd5, 0xc0, 0x51,
        0x36, 0x42, 0x6d, 0x75, 0x33, 0x4e, 0x2f, 0x63, 0x3a, 0x01, 0xda, 0xf7,
        0xc5, 0x9b, 0x38, 0x9d, 0xbd, 0x77, 0x2b, 0xe9, 0x88, 0x02, 0x4e, 0x19,
        0x9b, 0x7e, 0x78, 0xbf, 0x74, 0x5a, 0x90, 0xcb, 0x10, 0xfe, 0xb6, 0x39,
        0x32, 0x26, 0xea, 0x56, 0x2b, 0xc2, 0xee, 0xd8, 0xf4, 0xe9, 0x94, 0xf5,
        0xd7, 0x07, 0xd4, 0xee, 0xeb, 0xff, 0xe9, 0x55, 0x35, 0x6b, 0x56, 0xfe,
        0x57, 0x33, 0xc0, 0x77, 0x75, 0x81, 0xf3, 0x16, 0x63, 0x8b, 0xd8, 0x21,
        0x95, 0x68, 0x80, 0xfb, 0x7b, 0x25, 0x08, 0x5f,
    ];
    let frame = Ieee80211AuthFrame::parse(&raw).unwrap();
    assert_eq!(frame.algorithm(), Ieee80211AuthAlgorithm::Sae);
    let sae = frame.sae().unwrap();
    assert_eq!(sae.header.sta_mac(), Some(STA));
    assert_eq!(sae.header.bssid, AP);
    assert_eq!(sae.header.duration, 0x013a);
    assert_eq!(sae.header.seq_ctrl, 0x0020);
    assert_eq!(sae.transaction, 1);
    assert_eq!(sae.status_code, Ieee80211StatusCode::SaeHashToElement);
    assert_eq!(sae.body().len(), 2 + 32 + 64);
    assert_eq!(sae.body()[..2], [0x13, 0x00]);
    assert_eq!(&Ieee80211AuthFrameSae::parse(&raw).unwrap(), sae);
    assert_eq!(emit(sae), raw);
    assert_eq!(emit(&frame), raw);
}

// SAE confirm of a multi-link setup: the send-confirm counter and the
// confirm, then a Basic Multi-Link element naming the AP MLD.
#[test]
fn test_parse_mlo_sae_confirm() {
    let raw = vec![
        0xb0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
        0x03, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0xf9, 0xab, 0x02, 0xb8,
        0xc8, 0x22, 0x68, 0x72, 0x17, 0x08, 0x17, 0xb6, 0x04, 0x45, 0xaa, 0xae,
        0xb2, 0xe1, 0x93, 0xa7, 0xb9, 0x17, 0x80, 0x3c, 0xab, 0xf9, 0xa4, 0xcc,
        0x47, 0x2d, 0xf3, 0xa5, 0xff, 0x0a, 0x6b, 0x00, 0x00, 0x07, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    let frame = Ieee80211AuthFrame::parse(&raw).unwrap();
    let Ieee80211AuthFrame::Sae(sae) = &frame else {
        panic!("unexpected variant: {frame:?}");
    };
    assert_eq!(sae.transaction, 2);
    assert_eq!(sae.status_code, Ieee80211StatusCode::Success);
    assert_eq!(sae.body()[..2], [0x01, 0x00]);
    assert_eq!(sae.body()[34..], raw[64..]);
    assert_eq!(emit(&frame), raw);
}
