// SPDX-License-Identifier: MIT

// Multi-link operation, captured on an `nlmon` interface while hostapd 2.12
// and wpa_supplicant 2.12 ran on mac80211_hwsim radios of Linux 7.3.

use netlink_packet_core::{Emitable, ParseableParametrized};
use netlink_packet_generic::GenlHeader;

use crate::{Nl80211Attr, Nl80211Command, Nl80211Message};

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
