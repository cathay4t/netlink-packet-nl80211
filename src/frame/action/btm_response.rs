// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};

use super::buffer::{
    emit_action_frame, parse_action_frame, Ieee80211ActionFrameFixed,
};
use crate::{mac::ETH_ALEN, Ieee80211MgmtHeader};

/// A BSS Transition Management Response Action field after the Category
/// and WNM Action fields (IEEE 802.11-2024 `Figure 9-1279`): Dialog Token
/// (1) || BTM Status Code (1) || BSS Termination Delay (1) || Target BSSID
/// (0 or 6). The Target BSSID field is present only when the status is
/// [`Self::STATUS_ACCEPT`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211BtmResponse {
    /// Dialog token echoed from the BTM Request.
    pub dialog_token: u8,
    /// Response status code, one of the `BTM_STATUS_*` constants.
    pub status: u8,
    /// The BSSID of the BSS the STA transitions to, present only when
    /// [`Self::status`] is [`Self::STATUS_ACCEPT`]. wpa_supplicant sends
    /// zero octets when it has not picked the BSS yet.
    pub target_bssid: Option<[u8; ETH_ALEN]>,
}

impl Ieee80211BtmResponse {
    /// WNM action category (802.11-2020 Table 9-46).
    pub const CATEGORY: u8 = 10;
    /// BSS Transition Management Response action (802.11-2020 Table 9-459).
    pub const ACTION: u8 = 8;
    /// BTM Response status: accept (802.11-2020 Table 9-461).
    pub const STATUS_ACCEPT: u8 = 0;
    /// BTM Response status: reject, unspecified reason (802.11-2020 Table
    /// 9-461).
    pub const STATUS_REJECT_UNSPECIFIED: u8 = 1;

    pub fn new(
        dialog_token: u8,
        status: u8,
        target_bssid: Option<[u8; ETH_ALEN]>,
    ) -> Self {
        Self {
            dialog_token,
            status,
            target_bssid,
        }
    }

    /// Parse the Action body after the category and action octets.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let [dialog_token, status, _termination_delay, rest @ ..] = body else {
            return None;
        };
        let target_bssid = if *status == Self::STATUS_ACCEPT {
            Some(rest.get(..ETH_ALEN)?.try_into().ok()?)
        } else {
            None
        };
        Some(Self {
            dialog_token: *dialog_token,
            status: *status,
            target_bssid,
        })
    }

    /// Build the action frame body (category + action + body).
    pub fn build(&self) -> Vec<u8> {
        let mut frame = Vec::with_capacity(5 + ETH_ALEN);
        frame.push(Self::CATEGORY);
        frame.push(Self::ACTION);
        frame.push(self.dialog_token);
        frame.push(self.status);
        frame.push(0); // BSS Termination Delay (unused)
        if let Some(target_bssid) = &self.target_bssid {
            frame.extend_from_slice(target_bssid);
        }
        frame
    }
}

/// A full IEEE 802.11 WNM BSS Transition Management Response Action frame.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ActionFrameBtmResponse {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Parsed/buildable BTM Response body.
    pub response: Ieee80211BtmResponse,
    /// Raw Action body after the category and action octets.
    body: Vec<u8>,
}

impl Ieee80211ActionFrameBtmResponse {
    /// Create a BTM Response Action frame.
    pub fn new(
        header: Ieee80211MgmtHeader,
        response: Ieee80211BtmResponse,
    ) -> Self {
        let body = response.build().split_off(2);
        Self::from_fixed(
            Ieee80211ActionFrameFixed {
                header,
                category: Ieee80211BtmResponse::CATEGORY,
                action: Ieee80211BtmResponse::ACTION,
            },
            body,
            response,
        )
    }

    fn from_fixed(
        fixed: Ieee80211ActionFrameFixed,
        body: Vec<u8>,
        response: Ieee80211BtmResponse,
    ) -> Self {
        Self {
            header: fixed.header,
            response,
            body,
        }
    }

    /// The raw Action body after the category and action octets.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    fn fixed(&self) -> Ieee80211ActionFrameFixed {
        Ieee80211ActionFrameFixed {
            header: self.header,
            category: Ieee80211BtmResponse::CATEGORY,
            action: Ieee80211BtmResponse::ACTION,
        }
    }
}

impl Emitable for Ieee80211ActionFrameBtmResponse {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_action_frame(&self.fixed(), &self.body, out);
        Ok(())
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ActionFrameBtmResponse {
    /// Parse a full BTM Response Action frame.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (fixed, body) = parse_action_frame(buf.as_ref())?;
        if fixed.category != Ieee80211BtmResponse::CATEGORY
            || fixed.action != Ieee80211BtmResponse::ACTION
        {
            return Err(DecodeError::from(
                "not a BSS Transition Management Response Action frame",
            ));
        }
        let response = Ieee80211BtmResponse::parse(body)
            .ok_or(DecodeError::from("BTM Response body too short"))?;
        Ok(Self::from_fixed(fixed, body.to_vec(), response))
    }
}
