// SPDX-License-Identifier: MIT

// Multi-link operation, captured on an `nlmon` interface while hostapd 2.12
// and wpa_supplicant 2.12 ran on mac80211_hwsim radios of Linux 7.3.

use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    Ieee80211StatusCode, Nl80211Attr, Nl80211ChannelWidth, Nl80211Command,
    Nl80211HtWiphyChannelType, Nl80211Message, Nl80211MloLink,
};

fn assert_round_trip(raw: &[u8], expected: Nl80211Attr) {
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(raw).unwrap()).unwrap(),
        expected
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// The NL80211_CMD_ADD_LINK request hostapd sends to add link 0 to its AP
// MLD.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_add_link() {
    let raw = vec![
        0x94, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x33, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x39, 0x01, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00,
        0x02, 0x00, 0x00, 0xe2, 0xaa, 0xc6, 0x00, 0x00,
    ];
    let expected = Nl80211Message {
        cmd: Nl80211Command::AddLink,
        attributes: vec![
            Nl80211Attr::IfIndex(51),
            Nl80211Attr::MloLinkId(0),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0xe2, 0xaa, 0xc6]),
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

// NL80211_ATTR_MLO_LINKS of NL80211_CMD_NEW_INTERFACE for the station
// interface associated with the AP MLD: the kernel nests each link with
// NLA_F_NESTED, numbered by link ID plus one, with its address, channel and
// transmit power.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_new_interface_mlo_links() {
    let raw = vec![
        0x4c, 0x00, 0x38, 0x81, 0x48, 0x00, 0x01, 0x80, 0x05, 0x00, 0x39, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x4e, 0x57, 0xd0, 0xfb,
        0xe9, 0x92, 0x00, 0x00, 0x08, 0x00, 0x26, 0x00, 0x6c, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x22, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x27, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x9f, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0xa0, 0x00, 0x6c, 0x09, 0x00, 0x00, 0x08, 0x00, 0x62, 0x00,
        0xd0, 0x07, 0x00, 0x00,
    ];
    assert_round_trip(
        &raw,
        Nl80211Attr::MloLinks(vec![Nl80211MloLink::new(
            1,
            vec![
                Nl80211Attr::MloLinkId(0),
                Nl80211Attr::Mac([0x4e, 0x57, 0xd0, 0xfb, 0xe9, 0x92]),
                Nl80211Attr::WiphyFreq(2412),
                Nl80211Attr::WiphyFreqOffset(0),
                Nl80211Attr::WiphyChannelType(Nl80211HtWiphyChannelType::Ht20),
                Nl80211Attr::ChannelWidth(Nl80211ChannelWidth::Mhz(20)),
                Nl80211Attr::CenterFreq1(2412),
                Nl80211Attr::WiphyTxPowerLevel(2000),
            ],
        )]),
    );
}

// NL80211_ATTR_MLO_LINKS of the NL80211_CMD_CONNECT event: the kernel
// numbers the links from one, with the BSSID and status of each.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_connect_mlo_links() {
    let raw = vec![
        0x30, 0x00, 0x38, 0x81, 0x2c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x39, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0xf5, 0x00, 0x02, 0x00, 0x00, 0xe2,
        0xaa, 0xc6, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x4e, 0x57, 0xd0, 0xfb,
        0xe9, 0x92, 0x00, 0x00, 0x06, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_round_trip(
        &raw,
        Nl80211Attr::MloLinks(vec![Nl80211MloLink::new(
            1,
            vec![
                Nl80211Attr::MloLinkId(0),
                Nl80211Attr::Bssid([0x02, 0x00, 0x00, 0xe2, 0xaa, 0xc6]),
                Nl80211Attr::Mac([0x4e, 0x57, 0xd0, 0xfb, 0xe9, 0x92]),
                Nl80211Attr::StatusCode(Ieee80211StatusCode::Success),
            ],
        )]),
    );
}

// NL80211_ATTR_MLO_LINKS of the NL80211_CMD_ASSOCIATE request of
// wpa_supplicant, which numbers every link 0.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_captured_associate_mlo_links() {
    let raw = vec![
        0x24, 0x00, 0x38, 0x81, 0x20, 0x00, 0x00, 0x80, 0x05, 0x00, 0x39, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0xe2,
        0xaa, 0xc6, 0x00, 0x00, 0x08, 0x00, 0x26, 0x00, 0x6c, 0x09, 0x00, 0x00,
    ];
    assert_round_trip(
        &raw,
        Nl80211Attr::MloLinks(vec![Nl80211MloLink::new(
            0,
            vec![
                Nl80211Attr::MloLinkId(0),
                Nl80211Attr::Mac([0x02, 0x00, 0x00, 0xe2, 0xaa, 0xc6]),
                Nl80211Attr::WiphyFreq(2412),
            ],
        )]),
    );
}
