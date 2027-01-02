// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
};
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

#[test]
fn test_supported_commands_preserve_new_and_unknown_ids() {
    let commands = Nl80211Attr::SupportedCommands(
        [84, 157, 169, u8::MAX]
            .into_iter()
            .map(Nl80211Command::from)
            .collect(),
    );
    let mut buf = Vec::new();
    commands.emit(&mut buf).unwrap();
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&buf).unwrap()).unwrap(),
        Nl80211Attr::SupportedCommands(vec![
            Nl80211Command::ProbeClient,
            Nl80211Command::EpcsCfg,
            Nl80211Command::UpdateBeacon,
            Nl80211Command::Other(u8::MAX),
        ])
    );
}

#[test]
fn test_supported_commands_rejects_out_of_range_command() {
    let kind = Nl80211Attr::SupportedCommands(Vec::new()).kind();
    let mut raw = Vec::new();
    raw.extend_from_slice(&12u16.to_le_bytes());
    raw.extend_from_slice(&kind.to_le_bytes());
    raw.extend_from_slice(&8u16.to_le_bytes());
    raw.extend_from_slice(&1u16.to_le_bytes());
    raw.extend_from_slice(&0x101u32.to_le_bytes());
    assert!(Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).is_err());

    let mut valid = Vec::new();
    valid.extend_from_slice(&12u16.to_le_bytes());
    valid.extend_from_slice(&kind.to_le_bytes());
    valid.extend_from_slice(&8u16.to_le_bytes());
    valid.extend_from_slice(&1u16.to_le_bytes());
    valid.extend_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        Nl80211Attr::parse(&NlaBuffer::new(&valid).unwrap()).unwrap(),
        Nl80211Attr::SupportedCommands(vec![Nl80211Command::GetWiphy])
    );
}
