// SPDX-License-Identifier: MIT

// On-wire `NL80211_ATTR_*` bytes captured on the `nl0` netlink monitor on
// mac80211_hwsim. `NL80211_ATTR_FRAME_TYPE` and `NL80211_ATTR_FRAME_MATCH`
// were taken from the `NL80211_CMD_REGISTER_FRAME` messages hostapd 2.12 and
// wpa_supplicant 2.12 emit on Linux 7.3 when they initialise on an interface
// to register for management frames. `NL80211_ATTR_PRIVACY` was taken from a
// `NL80211_CMD_CONNECT` issued with
// `iw dev <ifname> connect <ssid> <bssid> key 0:<wepkey>`. Each `raw` blob is
// a single netlink attribute (length, type, value) padded to the netlink
// 4-byte alignment.

use netlink_packet_core::{Nla, NlaBuffer, Parseable};

use crate::{Ieee80211FrameType, Ieee80211FrameTypeMgmt, Nl80211Attr};

fn assert_frame_type(raw: Vec<u8>, subtype: Ieee80211FrameTypeMgmt) {
    let expected =
        Nl80211Attr::FrameType(Ieee80211FrameType::Management(subtype));
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_FRAME_TYPE of the management frames hostapd registers for, as
// it handles them itself instead of the kernel.
#[test]
fn test_captured_frame_type() {
    let raw = vec![0x06, 0x00, 0x65, 0x00, 0xb0, 0x00, 0x00, 0x00];
    assert_frame_type(raw, Ieee80211FrameTypeMgmt::Auth);

    let raw = vec![0x06, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert_frame_type(raw, Ieee80211FrameTypeMgmt::AssocReq);

    let raw = vec![0x06, 0x00, 0x65, 0x00, 0x20, 0x00, 0x00, 0x00];
    assert_frame_type(raw, Ieee80211FrameTypeMgmt::ReassocReq);

    let raw = vec![0x06, 0x00, 0x65, 0x00, 0xa0, 0x00, 0x00, 0x00];
    assert_frame_type(raw, Ieee80211FrameTypeMgmt::Disassoc);

    let raw = vec![0x06, 0x00, 0x65, 0x00, 0xc0, 0x00, 0x00, 0x00];
    assert_frame_type(raw, Ieee80211FrameTypeMgmt::Deauth);

    let raw = vec![0x06, 0x00, 0x65, 0x00, 0x40, 0x00, 0x00, 0x00];
    assert_frame_type(raw, Ieee80211FrameTypeMgmt::ProbeReq);

    let raw = vec![0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00];
    assert_frame_type(raw, Ieee80211FrameTypeMgmt::Action);
}

// NL80211_ATTR_FRAME_MATCH: the management frame body prefix to match, from
// CMD_REGISTER_FRAME.
#[test]
fn test_captured_frame_match() {
    let raw = vec![0x06, 0x00, 0x5b, 0x00, 0x01, 0x04, 0x00, 0x00];
    let expected = Nl80211Attr::FrameMatch(vec![0x01, 0x04]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_PRIVACY: flag indicating the BSS uses privacy (protected
// frames), from CMD_CONNECT.
#[test]
fn test_captured_privacy() {
    let raw = vec![0x04, 0x00, 0x46, 0x00];
    let expected = Nl80211Attr::Privacy;
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
