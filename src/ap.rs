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

const NL80211_PROBE_RESP_OFFLOAD_SUPPORT_WPS: u32 = 1 << 0;
const NL80211_PROBE_RESP_OFFLOAD_SUPPORT_WPS2: u32 = 1 << 1;
const NL80211_PROBE_RESP_OFFLOAD_SUPPORT_P2P: u32 = 1 << 2;
const NL80211_PROBE_RESP_OFFLOAD_SUPPORT_80211U: u32 = 1 << 3;

bitflags::bitflags! {
    /// Protocols a device answering Probe Requests by itself in AP mode
    /// supports, as advertised by `NL80211_ATTR_PROBE_RESP_OFFLOAD`. The
    /// device may still pass some Probe Requests of these protocols up to
    /// userspace.
    ///
    /// Mirrors the kernel `enum nl80211_probe_resp_offload_support_attr`.
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Nl80211ProbeRespOffloadSupport: u32 {
        /// Wi-Fi Protected Setup version 1.
        const Wps = NL80211_PROBE_RESP_OFFLOAD_SUPPORT_WPS;
        /// Wi-Fi Protected Setup version 2.
        const Wps2 = NL80211_PROBE_RESP_OFFLOAD_SUPPORT_WPS2;
        /// Wi-Fi Peer-to-Peer.
        const P2p = NL80211_PROBE_RESP_OFFLOAD_SUPPORT_P2P;
        /// IEEE 802.11u interworking.
        const Ieee80211U = NL80211_PROBE_RESP_OFFLOAD_SUPPORT_80211U;
        const _ = !0;
    }
}
