# Code review TODO

Items from a review of the crate. `[x]` items were fixed; `[ ]` items
remain open. Items under "Needs maintainer feedback" change public API,
wire behavior, or parsing policy and need a decision before changing.

## Bugs and improvements

- [x] **bytes bounds checks** `src/bytes.rs`: `get_bit()` checks
  `data.len() < index` instead of `<=`, so `index == data.len()` panics.
  `get_bits_as_u8()` subtracts `end - start` before checking
  `start <= end` and does not validate the upper bound. Fix both and add
  unit tests.
- [x] **attr supported commands truncation** `src/attr.rs`: parsing
  `NL80211_ATTR_SUPPORTED_COMMANDS` casts each `u32` command to `u8`, so
  values above `0xff` alias known commands or become `Other(0)`. Reject
  out-of-range values instead of truncating.
- [x] **key default type truncation** `src/key.rs`:
  `Nl80211KeyDefaultType::parse()` casts `kind_bare()` (`u16`) to `u8`,
  aliasing or losing unknown kinds above `0xff`. Reject out-of-range
  kinds instead.
- [ ] **eapol split_key_mic overflow** `src/eapol/key.rs`: the truncated
  error path computes `mic_len + KEY_DATA_LENGTH_LEN` with a
  caller-supplied `usize`, which overflows for huge values. Validate the
  supported MIC sizes or use checked arithmetic.
- [ ] **eapol OCI frequency mapping and matching** `src/eapol/kde.rs`:
  `Ieee80211Oci::from_freq()` maps 5 GHz channels 52-64/100-144/149-177
  to the wrong global operating classes (118/121/125 are correct, not
  116/117/118), truncates the channel to `u8` before range validation so
  6 GHz frequencies map to bogus 5 GHz OCIs, and `matches_freq()` ignores
  the operating class, accepting cross-band channel collisions. Fix the
  mapping, validate before narrowing, and compare operating class plus
  channel (including 40/80 MHz classes where needed).
- [ ] **band operating class mapping** `src/band.rs`:
  `Ieee80211OperatingClass` accepts wrong 6 GHz classes (`131..=155`
  instead of `131..=136`), uses `channel % 2 == 1` instead of the 6 GHz
  20 MHz channel set (`channel % 4 == 1`), treats all 2.4 GHz classes as
  wildcard channel ranges, and ignores per-class 5 GHz channel sets.
  Implement the Table E-4 global class mappings and fix the docs.
- [ ] **wiphy band capability endianness** `src/wiphy/band.rs`:
  `NL80211_BAND_ATTR_HT_CAPA` and `VHT_CAPA` are kernel `nla_put_u16`/
  `u32` native-endian attributes, but parsing and emission reuse the
  little-endian 802.11 IE codecs. Use native-endian helpers for these
  netlink attributes and add tests that work on all targets.
- [ ] **fixed-length BSSID and PMKID checks** `src/scan/bss_info.rs`,
  `src/scan/schedule.rs`, and `src/element.rs`: BSSID and PMKID parsers
  check `< expected` and copy the prefix, silently dropping trailing
  bytes on re-emit. Require exact lengths and add oversized-payload
  rejection tests.
- [ ] **RSNXE truncated field** `src/element.rs`:
  `Ieee80211ElementRsnExt::parse()` zero-pads when the buffer is shorter
  than the length announced by the Field length subfield, accepting
  truncated input and changing it on emit. Reject short payloads while
  still ignoring bytes beyond the announced length.
- [ ] **country element consistency** `src/element.rs`: emitting a
  Country element with no triplets is accepted but produces a body the
  parser rejects, and parsing ignores invalid trailing padding bytes.
  Reject empty triplet lists on emit and validate the padding and length
  parity on parse.
- [ ] **measurement Enable control requests** `src/measurement.rs`:
  an Enable control Measurement Request may omit the Measurement Request
  field, but parsing unconditionally dispatches LCI/Civic types to
  parsers that require data. Preserve the absent field (for example as
  `Other(Vec::new())`) and add a round-trip test.
- [ ] **BTM request error message** `src/frame/action/btm_request.rs`:
  `check_announced()` always says the Request Mode bit is needed, even
  when the bit is set and the field is missing. Distinguish the two
  error cases.
- [ ] **capability endianness documentation** `src/frame/capability.rs`:
  document that `Ieee80211CapabilityInfo`'s `Parseable`/`Emitable` impls
  use host-native `NLA_U16` encoding, while the 802.11 frame field is
  little-endian.
- [ ] **frame documentation citations** fix incorrect or unclear
  references in `src/frame.rs`, `src/frame/auth/main.rs`,
  `src/frame/action/btm_request.rs`, and
  `src/frame/action/btm_response.rs`.
- [ ] **auth frame test coverage** `src/frame/auth/`: add table-driven
  tests asserting every authentication algorithm number and parse/emit
  behavior for all auth frame variants.
- [ ] **extended features emission copy** `src/attr.rs` and
  `src/feature.rs`: avoid cloning the feature `Vec` on every emission
  of `Nl80211Attr::ExtFeatures` by borrowing the slice.
- [ ] **RSNE count overflow** `src/element.rs`: RSNE emission casts
  cipher, AKM, and PMKID counts with `as u16`. Return `EncodeError` when
  a public value has too many entries.
- [ ] **captured packet and round-trip test gaps** add emit-and-compare
  assertions for the captured AUTHENTICATE/ASSOCIATE and FullMAC CONNECT
  tests, a full attribute round trip for the zero-length control port
  ethertype flag, exact variant and emit checks for all EHT-MCS set
  sizes, and an attribute-level `ExtFeatures` round trip.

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
