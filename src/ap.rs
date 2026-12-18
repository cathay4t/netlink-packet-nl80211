// SPDX-License-Identifier: MIT

const NL80211_AP_SETTINGS_EXTERNAL_AUTH_SUPPORT: u32 = 1 << 0;
const NL80211_AP_SETTINGS_SA_QUERY_OFFLOAD_SUPPORT: u32 = 1 << 1;

bitflags::bitflags! {
    /// Flags userspace sets on the access point it starts, carried by
    /// `NL80211_ATTR_AP_SETTINGS_FLAGS` in `NL80211_CMD_START_AP`.
    ///
    /// Mirrors the kernel `enum nl80211_ap_settings_flags`.
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Nl80211ApSettingsFlags: u32 {
        /// Userspace supports external authentication, e.g. it runs SAE
        /// through `NL80211_CMD_EXTERNAL_AUTH` for a driver with an AP SME.
        const ExternalAuthSupport = NL80211_AP_SETTINGS_EXTERNAL_AUTH_SUPPORT;
        /// Userspace leaves the SA Query procedures to a driver advertising
        /// `NL80211_AP_SME_SA_QUERY_OFFLOAD`.
        const SaQueryOffloadSupport =
            NL80211_AP_SETTINGS_SA_QUERY_OFFLOAD_SUPPORT;
        const _ = !0;
    }
}
