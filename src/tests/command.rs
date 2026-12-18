// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, ParseableParametrized};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::{Nl80211Attr, Nl80211Command, Nl80211Message};

// The kernel's NL80211_CMD_FRAME reply holding the NL80211_ATTR_COOKIE of
// the broadcast Deauthentication frame hostapd 2.12 sent with
// NL80211_CMD_FRAME on starting the AP, captured on an `nlmon` interface on
// mac80211_hwsim radios of Linux 7.3. NL80211_CMD_ACTION is the former name
// of the command.
#[test]
fn test_parse_frame_reply_as_action() {
    let raw = vec![
        0x3b, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x58, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let message = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    assert_eq!(
        message,
        Nl80211Message {
            cmd: Nl80211Command::Action,
            attributes: vec![Nl80211Attr::Cookie(1)],
        }
    );
    assert_eq!(message.cmd, Nl80211Command::Frame);
    assert_eq!(message.command(), raw[0]);

    let mut buf = Vec::new();
    message.emit(&mut buf).unwrap();
    assert_eq!(buf, raw[4..]);
}
