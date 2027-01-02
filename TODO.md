# Code review TODO

Remaining items from a review of the crate. Items under "Needs maintainer
feedback" change public API, wire behavior, or parsing policy and need a
decision before changing.

## Needs maintainer feedback

- [ ] **key type enum names** `src/key.rs`: `Nl80211KeyType::Pmk`
  models value 2, which kernel UAPI defines as `NL80211_KEYTYPE_PEERKEY`;
  `CIGTK` (3) is not modeled. Renaming/adding variants is a public API
  change.
- [ ] **ScanFrequencies nested flag** `src/attr.rs`:
  `Nl80211Attr::ScanFrequencies` is emitted without `NLA_F_NESTED` even
  though the kernel policy declares it `NLA_NESTED`. Setting the flag
  changes wire output and captured round-trip tests. Audit `Key`,
  `RekeyData`, and `WowlanTriggers` for the same issue.
- [ ] **missing newer UAPI definitions** model newer commands and
  attributes such as `PROBE_PEER`, key `LTF_SEED`, and commands/attrs
  beyond the current UAPI snapshot. Decide how closely to track kernel
  UAPI.
- [ ] **ext feature From<usize> truncation** `src/feature.rs`: the
  `From<usize>` conversion truncates values above `u32::MAX`; changing
  to `TryFrom` or removing the impl changes the public API.
- [ ] **BSS probe response flag semantics**
  `src/scan/bss_info.rs`: `NL80211_BSS_PRESP_DATA` is a kernel flag, not
  raw probe-response IEs. Model it as a flag (public API break).
- [ ] **unrepresentable enum emit values**
  `src/station/rate_info.rs`, `src/channel.rs`, and
  `src/iface/iface_type.rs`: unsupported `MhzWidth`/RU allocations log
  and emit sentinel wire values (`u16::MAX`, `u8::MAX`, `u32::MAX`), and
  `Nl80211Iftype::Other(u32)` is truncated to `u16` in `Nla::kind()`.
  Decide how to reject or represent these values.
- [ ] **EHT MCS/NSS role context** `src/wifi7.rs`: EHT Capabilities
  parsing assumes the 4-octet non-AP 20 MHz-only MCS map when HE width
  bits are zero, but an AP uses a 3-octet map; the no-HE inference path
  can also reject valid elements when multiple MCS lengths match. Needs
  role context or an API/representation decision.
- [ ] **EAPOL-Key no-MIC Message 1** `src/eapol/key.rs`: when Key MIC
  Present is clear, parsing treats the mandatory zero Key MIC field as
  absent, dropping Key Data and changing emission. This was deliberately
  introduced by commit `0c2648d`; clarify the non-AEAD vs AEAD
  representation and emit validation together.
- [ ] **EAPOL Transition Disable bitmap length** `src/eapol/kde.rs`:
  the WPA3 KDE bitmap is variable length, but only a one-octet bitmap is
  parsed; longer bitmaps fall back to `Element(Vendor)`. Needs a
  representation/API decision that preserves extra octets.
- [ ] **EAPOL-EAP payload validation** `src/eapol/eap.rs` and
  `src/eapol/header.rs`: validate EAP code/length and EAPOL protocol
  version, or document that payloads are intentionally raw.
- [ ] **FTE MIC length with multiple AKMs** `src/eapol/kde.rs`: Key Data
  parsing only propagates an AKM when the RSNE lists exactly one; an FTE
  after a multi-AKM RSNE uses the wrong MIC length. Needs a heuristic or
  caller-provided AKM API choice.
- [ ] **EAPOL KDE reserved fields** `src/eapol/kde.rs`: GTK and Key ID
  KDEs normalize reserved bits and accept invalid lengths/key IDs.
  Decide whether to validate or preserve as vendor elements.
- [ ] **CQM RSSI threshold list** `src/cqm.rs`:
  `NL80211_ATTR_CQM_RSSI_THOLD` can carry a list of `s32` thresholds
  when `NL80211_EXT_FEATURE_CQM_RSSI_LIST` is set, but is modeled as a
  single `i32`. Changing to a list is a public API change.
- [ ] **extensible HT/VHT capability elements** `src/wifi4.rs` and
  `src/wifi5.rs`: HT and VHT Capabilities elements are extensible, but
  trailing octets are silently dropped on parse/emit. Decide whether to
  preserve them or reject over-length elements, consistently with other
  extensible elements.
- [ ] **FTE subelement validation** `src/ft.rs`: R0KH-ID, GTK, IGTK, and
  BIGTK parsing accepts lengths/key IDs outside the spec; fall back to
  `Other` or reject consistently. Validate MIC length against the
  MIC Length subfield/AKM on emit only if the API carries enough context.
- [ ] **status code 125 name** `src/event_status.rs`: the public variant
  and strings say "not supported" while IEEE 802.11-2024 defines
  `DENIED_LOCAL_MAC_ADDRESS_POLICY_VIOLATION`. Renaming is a public API
  change.
- [ ] **tx power level signedness** `src/attr.rs`:
  `NL80211_ATTR_WIPHY_TX_POWER_LEVEL` is signed mBm in UAPI but modeled
  as `u32`. Changing the variant to `i32` is a public API break.
- [ ] **SSID maximum length** `src/ssid.rs`: constructors, parsing, and
  emission accept SSIDs longer than 32 octets. Decide whether to enforce
  the protocol maximum.
- [ ] **HT Control (`+HTC`) management frames** `src/frame/` typed frame
  parsers assume the body starts after 24 header octets even when `+HTC`
  is set (the 4-octet HT Control field is missing from the header
  buffer), and emit headers with `+HTC` without the field. Decide between
  rejecting `+HTC` in typed frames or modeling the HT Control field.
- [ ] **sta_mac group-addressed frames** `src/frame/header.rs`:
  `sta_mac()` returns the multicast/broadcast destination for
  group-addressed AP frames. Needs an API decision (for example
  `Option`).
- [ ] **frame type unknown nested attributes**
  `src/frame.rs`: `Nl80211IftypeFrameType::parse()` drops nested
  attributes other than `NL80211_ATTR_FRAME_TYPE`, violating round-trip
  preservation if kernel adds more. Preserving them changes the struct.
- [ ] **fixed-length parser trailing bytes policy**
  `src/bytes.rs` `parse_array()` and callers in
  `src/wiphy/wowlan.rs`, `src/wiphy/band.rs`, and elsewhere accept
  oversized payloads and drop trailing bytes. Decide whether leniency is
  intentional or use exact checks broadly.
