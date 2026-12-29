// SPDX-License-Identifier: MIT

//! IEEE 802.1X EAPOL PDU parsing and building.

mod eap;
mod header;
mod kde;
mod key;
mod logoff;
mod main;

pub(crate) use self::kde::{check_key_id, KEY_ID_MASK};
pub use self::{
    eap::Ieee80211EapolEapFrame,
    kde::{
        Ieee80211GtkKde, Ieee80211KeyData, Ieee80211KeyDataElement,
        Ieee80211MgmtKeyKde, Ieee80211Oci, Ieee80211TransitionDisable,
    },
    key::{
        Ieee80211EapolKeyDescriptorVersion, Ieee80211EapolKeyFrame,
        Ieee80211EapolKeyInfoFlags,
    },
    logoff::Ieee80211EapolLogoffFrame,
    main::Ieee80211EapolFrame,
};
