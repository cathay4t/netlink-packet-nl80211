# Code review TODO

These items need a decision on public API, wire behavior, or parsing
policy. The suggestions below are proposals, not approved changes.

## Needs maintainer feedback

- [ ] **key type enum names** `src/key.rs`: `Nl80211KeyType::Pmk`
  models value 2, which the kernel defines as `NL80211_KEYTYPE_PEERKEY`.
  **Suggestion:** At the next API break, rename `Pmk` to `PeerKey` (2)
  and add `Cigtk` for `NL80211_KEYTYPE_CIGTK` (3). Do not alias `Pmk`
  to `PeerKey`: the PMK is a separate `Nl80211Attr::Pmk`. Test both
  numeric conversions for 0-3 and an unknown `Other(u32)` value.

- [ ] **ScanFrequencies nested flag** `src/attr.rs`:
  Linux `net/wireless/nl80211.c` declares `ScanFrequencies`, `Key`,
  `RekeyData` and `WowlanTriggers` as `NLA_NESTED` but emits all four
  with `nla_nest_start_noflag()`.
  **Suggestion:** Keep emitting without `NLA_F_NESTED` unless a
  captured request shows a need for it. The current variants cannot
  remember the incoming flag. Test that both forms parse identically
  via `kind_bare()` and round-trip the captures in `src/tests/key.rs`
  and `src/tests/wowlan.rs` without adding flags.

- [ ] **missing newer UAPI definitions** `src/command.rs`, `src/key.rs`
  and `src/attr.rs`: decide how closely to track `nl80211.h`.
  **Suggestion:** Check the header at each release, but add typed
  support for new IDs such as `EPCS_CFG` (157) as captures become
  available. Keep `Other` for the rest. `PROBE_CLIENT` is an alias for
  `PROBE_PEER` (84), not a second command. At the next API break, make
  `ProbePeer` the variant and `ProbeClient` an associated constant like
  `Action`. Test both names against the capture in `src/tests/wiphy.rs`.
  For `NL80211_KEY_LTF_SEED` (11), add
  `Nl80211KeyAttr::LtfSeed(Vec<u8>)` with a `NEW_KEY` round trip.

- [ ] **ext feature `From<usize>` truncation** `src/feature.rs`: indices
  above `u32::MAX` can wrap to known features.
  **Suggestion:** Replace `From<usize>` with `TryFrom<usize>` using
  `u32::try_from`, retaining `From<u32>`. The two `usize` impls cannot
  coexist because of Rust's blanket `TryFrom` impl. On 64-bit targets
  test that `u32::MAX` converts to `Other` and the next index fails
  rather than becoming `VhtIbss`. Keep the NLA size limit on emission.

- [ ] **BSS probe response flag semantics**
  `src/scan/bss_info.rs`: `NL80211_BSS_PRESP_DATA` is a kernel flag, not
  raw probe-response IEs.
  **Suggestion:** Replace `RawProbeResponseInformationElements(Vec<u8>)`
  with a unit variant `ProbeResponseData`. Its presence identifies the
  source of `RawInformationElements` and `Tsf`; absence does not prove
  they came from a beacon. Round-trip the flag in `src/tests/scan.rs`
  and keep unexpected nonempty payloads as `Other(DefaultNla)`.

- [ ] **unrepresentable enum emit values**
  `src/station/rate_info.rs`, `src/channel.rs`, and
  `src/iface/iface_type.rs`: unsupported widths and RU allocations emit
  sentinels, and `Nla::kind()` can truncate `Nl80211Iftype::Other(u32)`.
  **Suggestion:** Use enums for representable MHz widths and tone counts
  rather than inventing wire codes. Keep `Other` for actual unknown
  codes. Since `kind()` cannot fail, use a checked wrapper for interface
  types used as NLA kinds, including `Nl80211IftypeFrameType` in
  `src/frame.rs`. Test `0x3fff` vs `0x4000` (`NLA_TYPE_MASK` excludes
  both flag bits); scalar `NL80211_ATTR_IFTYPE` must still support the
  full `u32`.

- [ ] **EHT MCS/NSS role context** `src/wifi7.rs`: EHT Capabilities
  parsing assumes a non-AP sender when the HE width bits are zero.
  **Suggestion:** Pass the sender role alongside HE capabilities via
  `ParseableParametrized`. With zero width bits test a 3-octet map for
  an AP and 4 octets for a 20 MHz-only non-AP STA (IEEE 802.11be-2024
  9.4.2.323.4). Without context, infer only a unique MCS/PPE split.
  If several fit, keep the whole IE as `Ieee80211Element::Other` with
  its extension ID rather than losing the IE list. Reject truncation.

- [ ] **EAPOL-Key no-MIC Message 1** `src/eapol/key.rs`: when Key MIC
  Present is clear the parser can mistake the first two zero MIC octets
  for Key Data Length and discard the actual Key Data.
  **Suggestion:** Honor `parse_with_param` even with the bit clear:
  use an empty `key_mic` for AEAD and a zero-filled 16-, 24- or 32-octet
  field for non-AEAD (IEEE 802.11-2024 12.7.2). Enforce those layouts
  on emit and reject an empty MIC when the bit is set. Without context,
  prefer an exact Key Data Length match before allowing driver padding.
  Test nonempty Key Data in both layouts and retain the padded MT7925E
  regression from `0c2648d`.

- [ ] **EAPOL Transition Disable bitmap length** `src/eapol/kde.rs`:
  longer bitmaps already round-trip as `Element(Vendor)` but callers
  cannot read the known flags from them.
  **Suggestion:** Keep `TransitionDisable` for one octet and add
  `TransitionDisableExtended(Ieee80211TransitionDisable, Vec<u8>)` for
  longer bitmaps (WPA3 v3.3, Table 4). Preserve unknown first-octet
  bits and the entire suffix, including trailing zeros. Test both sizes
  and leave an empty bitmap as a vendor element.

- [ ] **EAPOL-EAP payload validation** `src/eapol/eap.rs` and
  `src/eapol/header.rs`: should this codec enforce EAP semantics?
  **Suggestion:** Document `payload` as opaque EAP bytes and retain
  unknown protocol versions. Check packet type and outer EAPOL body
  length, leaving EAP code and inner length checks to the EAP consumer.
  Test that an unknown code round-trips but a truncated outer body
  fails typed parsing and is preserved by `Ieee80211EapolFrame::Other`.

- [ ] **FTE MIC length with multiple AKMs** `src/eapol/kde.rs` and
  `src/element.rs`: an RSNE listing several AKMs does not identify the
  negotiated one. The MIC Length subfield can be reserved.
  **Suggestion:** Extend the FTE's `ParseableParametrized` API to
  `Ieee80211KeyData` and `Ieee80211Elements`. Prefer the caller's AKM
  over single-AKM inference. If several MIC sizes remain possible,
  preserve the FTE as `Other` rather than picking the first suite.
  Test a mixed 16/24-octet case and check the offsets of both nonces.

- [ ] **EAPOL KDE reserved fields** `src/eapol/kde.rs`: GTK and Key ID
  KDEs silently clear reserved bits on re-emission.
  **Suggestion:** Keep a complete KDE as `Element(Vendor)` if reserved
  bits are set, the GTK is empty or inconsistent with a known cipher,
  or the Key ID KDE is not two octets with ID 0 or 1. Keep GTK IDs 0-3
  distinct from pairwise IDs. Reject invalid typed values on emit.
  Test byte preservation for each fallback and reject truncated bodies.

- [ ] **CQM RSSI threshold list** `src/cqm.rs`:
  `NL80211_ATTR_CQM_RSSI_THOLD` can carry a list of `s32` thresholds
  when `NL80211_EXT_FEATURE_CQM_RSSI_LIST` is set, but is modeled as a
  single `i32`.
  **Suggestion:** Keep `RssiThold(i32)` for exactly four octets. Add
  `RssiTholdList(Vec<i32>)` for zero or multiple thresholds, encoded
  consecutively in native byte order, not as nested NLAs. Reject partial
  words and preserve the supplied order. Test an empty list, the single
  zero used to disable monitoring, and multiple negative thresholds.

- [ ] **extensible HT/VHT capability elements** `src/wifi4.rs` and
  `src/wifi5.rs`: parsing drops octets beyond the 26-octet HT and
  12-octet VHT prefixes.
  **Suggestion:** Preserve an `extra: Vec<u8>` suffix on both elements
  and initialize it empty in `new()`. This costs `Copy` but keeps known
  fields accessible on newer IEs. Round-trip extended and ordinary IEs
  and reject short ones. Keep fixed-size nl80211 capability and mask
  length checks separate from the IE rules.

- [ ] **FTE subelement validation** `src/ft.rs`: R0KH-ID, GTK, IGTK, and
  BIGTK parsing accepts lengths/key IDs outside the spec.
  **Suggestion:** As for R1KH-ID, keep complete but invalid subelements
  as `Other(id, data)`. Reject truncation and invalid typed emission.
  Test R0KH-ID lengths 1-48 and key IDs 0-3 (GTK), 4-5 (IGTK) and
  6-7 (BIGTK).
  Check wrapped sizes (24-40 octets) against the declared key length,
  padding and wrap overhead. Only compare MIC length to the subfield
  when the negotiated AKM makes it meaningful.

- [ ] **status code 125 name** `src/event_status.rs`: the public variant
  and strings say "not supported" while IEEE 802.11-2024 defines
  `DENIED_LOCAL_MAC_ADDRESS_POLICY_VIOLATION`.
  **Suggestion:** At the next API break use
  `DeniedLocalMacAddressPolicyViolation` and display
  `denied_local_mac_address_policy_violation`. Keep accepting
  `denied_local_mac_address_not_supported` in `FromStr` for existing
  configurations. Test both spellings against the same wire value 125.

- [ ] **tx power level signedness** `src/attr.rs`:
  `NL80211_ATTR_WIPHY_TX_POWER_LEVEL` is signed mBm in UAPI but modeled
  as `u32`.
  **Suggestion:** Use `WiphyTxPowerLevel(i32)` with `parse_i32` and
  `append_i32`. This breaks callers using `u32` but keeps the same four
  native-endian octets even though Linux uses `NLA_U32`. Round-trip a
  negative level and the 2000 mBm capture in `src/tests/mlo.rs`.

- [ ] **SSID maximum length** `src/ssid.rs`: constructors, parsing, and
  emission accept SSIDs longer than 32 octets.
  **Suggestion:** Enforce the limit once in `Nl80211Ssid` with a
  fallible constructor and `TryFrom` instead of infallible conversions.
  Use it for SSID IEs, direct attributes, scan lists and scheduled scan
  matches. Preserve oversized input in the enclosing `Other` variant
  rather than truncating it. Test the empty wildcard, 32 binary octets
  including NUL, and rejection by the constructor at 33 octets.

- [ ] **HT Control (`+HTC`) management frames** `src/frame/`: typed
  parsers start the body at octet offset 24 even with `+HTC` set, and
  emitters omit the four HT Control octets.
  **Suggestion:** Model `ht_control: Option<[u8; 4]>` in
  `Ieee80211MgmtHeader`, defaulting to `None`. Split off the header
  before parsing the body, including in the association, authentication
  and action buffers that embed the 24-octet header today. Test body
  offsets 24 and 28, truncated HT Control, and rejection of a flag/field
  mismatch on emit.

- [ ] **sta_mac group-addressed frames** `src/frame/header.rs`:
  `sta_mac()` returns the multicast/broadcast destination for
  group-addressed AP frames.
  **Suggestion:** Return `Option<[u8; 6]>` at the next API break.
  Return the unicast address opposite the BSSID in either direction,
  or `None` when no individual STA can be identified. Cover both
  unicast directions, multicast and broadcast in `src/tests/frame.rs`.

- [ ] **frame type unknown nested attributes**
  `src/frame.rs`: `Nl80211IftypeFrameType::parse()` drops nested
  attributes other than `NL80211_ATTR_FRAME_TYPE`.
  **Suggestion:** Change `attributes` to one ordered list of a
  non-exhaustive enum with `FrameType(Ieee80211FrameType)` and
  `Other(DefaultNla)`. A separate unknown list loses ordering. Keep
  `new()` accepting frame types by wrapping them. Test an unknown
  flagged child between repeated frame types in both RX and TX lists.

- [ ] **fixed-length parser trailing bytes policy**
  `src/bytes.rs`: `parse_array()` reads a prefix, so callers parsing
  whole fixed-size attributes can silently discard extra bytes.
  **Suggestion:** Require exact lengths for standalone values like
  WoWLAN TCP addresses and fixed-size fields in `src/wiphy/band.rs`.
  Rename the prefix helper to `parse_array_prefix` for callers that
  consume the rest, such as `Nl80211WowlanTcpDataToken` in
  `src/wiphy/wowlan.rs`. Test one byte short, exact and one byte long,
  plus a token stream that must survive a round trip.
