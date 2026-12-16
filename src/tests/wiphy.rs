// SPDX-License-Identifier: MIT

// Attributes of the NL80211_CMD_NEW_WIPHY dump replies sent by Linux 7.3
// for a mac80211_hwsim radio while `iw phy` ran, captured on an `nlmon`
// interface.

use netlink_packet_core::{Nla, NlaBuffer, Parseable};

use crate::Nl80211Attr;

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
