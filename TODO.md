# Code review TODO

## Needs maintainer feedback

- [ ] **newer UAPI attributes** `src/key.rs` and `src/attr.rs`: decide
  which attributes to type as the kernel UAPI grows.
  **Suggestion:** Check the header at each release and prioritize
  attributes with representative captures. Keep `Other` for the rest.
  Request `nlmon` captures of `NEW_KEY` with `NL80211_KEY_LTF_SEED` (11)
  and `EPCS_CFG` with `NL80211_ATTR_EPCS` (336) to round-trip a
  `Nl80211KeyAttr::LtfSeed(Vec<u8>)` and an `Nl80211Attr::Epcs` flag.
