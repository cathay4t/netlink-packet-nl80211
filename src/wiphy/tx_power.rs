// SPDX-License-Identifier: MIT

const NL80211_TX_POWER_AUTOMATIC: u32 = 0;
const NL80211_TX_POWER_LIMITED: u32 = 1;
const NL80211_TX_POWER_FIXED: u32 = 2;

/// Transmit power setting type, used with
/// `NL80211_ATTR_WIPHY_TX_POWER_SETTING` and
/// `NL80211_ATTR_STA_TX_POWER_SETTING`.
///
/// Mirrors the kernel `enum nl80211_tx_power_setting`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum Nl80211TxPowerSetting {
    /// Automatically determine transmit power.
    #[default]
    Automatic,
    /// Limit TX power by the mBm parameter.
    Limited,
    /// Fix TX power to the mBm parameter.
    Fixed,
    /// Any other / kernel-version-specific value.
    Other(u32),
}

impl From<u32> for Nl80211TxPowerSetting {
    fn from(d: u32) -> Self {
        match d {
            NL80211_TX_POWER_AUTOMATIC => Self::Automatic,
            NL80211_TX_POWER_LIMITED => Self::Limited,
            NL80211_TX_POWER_FIXED => Self::Fixed,
            _ => Self::Other(d),
        }
    }
}

impl From<Nl80211TxPowerSetting> for u32 {
    fn from(v: Nl80211TxPowerSetting) -> u32 {
        match v {
            Nl80211TxPowerSetting::Automatic => NL80211_TX_POWER_AUTOMATIC,
            Nl80211TxPowerSetting::Limited => NL80211_TX_POWER_LIMITED,
            Nl80211TxPowerSetting::Fixed => NL80211_TX_POWER_FIXED,
            Nl80211TxPowerSetting::Other(d) => d,
        }
    }
}
