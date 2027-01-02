# Code review TODO

These items need a decision on public API, wire behavior, or parsing
policy. The suggestions below are proposals, not approved changes.

## Needs maintainer feedback

- [ ] **newer UAPI attributes** `src/key.rs` and `src/attr.rs`: decide
  which attributes to type as the kernel UAPI grows.
  **Suggestion:** Check the header at each release and prioritize
  attributes with representative captures. Keep `Other` for the rest.
  Request `nlmon` captures of `NEW_KEY` with `NL80211_KEY_LTF_SEED` (11)
  and `EPCS_CFG` with `NL80211_ATTR_EPCS` (336) to round-trip a
  `Nl80211KeyAttr::LtfSeed(Vec<u8>)` and an `Nl80211Attr::Epcs` flag.

- [ ] **HT Control (`+HTC`) management frames** `src/frame/`: typed
  parsers start the body at octet offset 24 even with `+HTC` set, and
  emitters omit the four HT Control octets.
  **Suggestion:** Model `ht_control: Option<[u8; 4]>` in
  `Ieee80211MgmtHeader`, defaulting to `None`. Split off the header
  before parsing the body, including in the association, authentication
  and action buffers that embed the 24-octet header today. Test body
  offsets 24 and 28, truncated HT Control, and rejection of a flag/field
  mismatch on emit.
