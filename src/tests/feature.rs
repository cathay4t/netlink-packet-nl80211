// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    feature::{Nl80211ExtFeature, Nl80211ExtFeatures},
    Nl80211Attr,
    Nl80211ExtFeature::{
        AssocFrameEncryption, BeaconRateEht, BeaconRateHt, Eppke,
        FastRoamOffload, FourWayHandshakeStaPsk, Ieee8021xAuth, ProbeAp,
        RocAddrFilter, SetKeyLtfSeed, UpdateBeacon,
    },
};

#[test]
fn parses_all_bits_in_each_extended_feature_byte() {
    let parsed =
        Nl80211ExtFeatures::parse(&[0x80, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x80])
            .unwrap();

    assert_eq!(
        vec![
            BeaconRateHt,
            FourWayHandshakeStaPsk,
            Nl80211ExtFeature::Other(79),
        ],
        parsed.0
    );
}

#[test]
fn parses_features_added_after_spp_amsdu() {
    let mut payload = vec![0u8; Nl80211ExtFeatures::CURRENT_LENGTH];
    for index in 69..=77 {
        payload[index / 8] |= 1 << (index % 8);
    }

    let parsed = Nl80211ExtFeatures::parse(&payload).unwrap();
    assert_eq!(
        vec![
            BeaconRateEht,
            Eppke,
            AssocFrameEncryption,
            Ieee8021xAuth,
            RocAddrFilter,
            SetKeyLtfSeed,
            ProbeAp,
            FastRoamOffload,
            UpdateBeacon,
        ],
        parsed.0
    );
}

#[test]
fn retains_unknown_feature_indices() {
    let parsed =
        Nl80211ExtFeatures::parse(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0]).unwrap();

    assert_eq!(
        vec![Nl80211ExtFeature::Other(78), Nl80211ExtFeature::Other(79),],
        parsed.0
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn feature_indices_do_not_wrap_to_known_features() {
    let max = u32::MAX as usize;
    assert_eq!(
        Nl80211ExtFeature::try_from(max).unwrap(),
        Nl80211ExtFeature::Other(u32::MAX)
    );
    assert!(Nl80211ExtFeature::try_from(max + 1).is_err());
}

#[test]
fn emission_grows_for_current_and_future_features() {
    let features = vec![
        Nl80211ExtFeature::SppAmsduSupport,
        Nl80211ExtFeature::UpdateBeacon,
        Nl80211ExtFeature::Other(80),
    ];
    let mut data = Vec::new();

    Nl80211ExtFeatures::from(&features).emit(&mut data).unwrap();

    assert_eq!(11, data.len());
    assert_eq!(1 << 4, data[8]);
    assert_eq!(1 << 5, data[9]);
    assert_eq!(1 << 0, data[10]);
    assert_eq!(features, Nl80211ExtFeatures::parse(&data).unwrap().0);
}

#[test]
fn emission_rejects_indices_that_do_not_fit_an_nla() {
    let features = vec![Nl80211ExtFeature::Other(u32::MAX)];
    let mut data = Vec::new();

    assert!(Nl80211ExtFeatures::from(&features).emit(&mut data).is_err());
}

#[test]
fn ext_features_attribute_round_trips() {
    for features in [
        Vec::new(),
        vec![Nl80211ExtFeature::VhtIbss, Nl80211ExtFeature::Other(80)],
    ] {
        let attr = Nl80211Attr::ExtFeatures(features);
        let mut raw = Vec::new();
        attr.emit(&mut raw).unwrap();
        assert_eq!(
            Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
            attr
        );
    }

    let kind = Nl80211Attr::ExtFeatures(Vec::new()).kind();
    let mut short = Vec::new();
    short.extend_from_slice(&6u16.to_le_bytes());
    short.extend_from_slice(&kind.to_le_bytes());
    short.extend_from_slice(&[0x01, 0x00]);
    let parsed = Nl80211Attr::parse(&NlaBuffer::new(&short).unwrap()).unwrap();
    assert_eq!(
        parsed,
        Nl80211Attr::ExtFeatures(vec![Nl80211ExtFeature::VhtIbss])
    );
    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&emitted).unwrap()).unwrap(),
        parsed
    );
}
