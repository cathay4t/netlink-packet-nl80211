// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u8, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};

use super::buffer::{
    emit_action_frame, parse_action_frame, Ieee80211ActionFrameFixed,
};
use crate::{
    element::parse_complete_elements, Ieee80211Element, Ieee80211MgmtHeader,
};

/// BSS Transition Query Reason field of a BSS Transition Management Query
/// frame (IEEE 802.11-2024 `Table 9-238`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211BtmQueryReason {
    Unspecified,
    ExcessiveFrameLoss,
    ExcessiveDelay,
    InsufficientQosCapacity,
    FirstAssociationToEss,
    LoadBalancing,
    BetterApFound,
    DeauthenticatedOrDisassociated,
    Ieee8021xEapAuthenticationFailed,
    FourWayHandshakeFailed,
    ReplayCounterFailures,
    DataMicFailures,
    MaxRetransmissionsExceeded,
    BroadcastDisassociations,
    BroadcastDeauthentications,
    PreviousTransitionFailed,
    LowRssi,
    RoamFromNonIeee80211System,
    ReceivedBssTransitionRequest,
    PreferredCandidateListIncluded,
    LeavingEss,
    /// A reserved value.
    Other(u8),
}

impl From<u8> for Ieee80211BtmQueryReason {
    fn from(d: u8) -> Self {
        match d {
            0 => Self::Unspecified,
            1 => Self::ExcessiveFrameLoss,
            2 => Self::ExcessiveDelay,
            3 => Self::InsufficientQosCapacity,
            4 => Self::FirstAssociationToEss,
            5 => Self::LoadBalancing,
            6 => Self::BetterApFound,
            7 => Self::DeauthenticatedOrDisassociated,
            8 => Self::Ieee8021xEapAuthenticationFailed,
            9 => Self::FourWayHandshakeFailed,
            10 => Self::ReplayCounterFailures,
            11 => Self::DataMicFailures,
            12 => Self::MaxRetransmissionsExceeded,
            13 => Self::BroadcastDisassociations,
            14 => Self::BroadcastDeauthentications,
            15 => Self::PreviousTransitionFailed,
            16 => Self::LowRssi,
            17 => Self::RoamFromNonIeee80211System,
            18 => Self::ReceivedBssTransitionRequest,
            19 => Self::PreferredCandidateListIncluded,
            20 => Self::LeavingEss,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211BtmQueryReason> for u8 {
    fn from(v: Ieee80211BtmQueryReason) -> u8 {
        match v {
            Ieee80211BtmQueryReason::Unspecified => 0,
            Ieee80211BtmQueryReason::ExcessiveFrameLoss => 1,
            Ieee80211BtmQueryReason::ExcessiveDelay => 2,
            Ieee80211BtmQueryReason::InsufficientQosCapacity => 3,
            Ieee80211BtmQueryReason::FirstAssociationToEss => 4,
            Ieee80211BtmQueryReason::LoadBalancing => 5,
            Ieee80211BtmQueryReason::BetterApFound => 6,
            Ieee80211BtmQueryReason::DeauthenticatedOrDisassociated => 7,
            Ieee80211BtmQueryReason::Ieee8021xEapAuthenticationFailed => 8,
            Ieee80211BtmQueryReason::FourWayHandshakeFailed => 9,
            Ieee80211BtmQueryReason::ReplayCounterFailures => 10,
            Ieee80211BtmQueryReason::DataMicFailures => 11,
            Ieee80211BtmQueryReason::MaxRetransmissionsExceeded => 12,
            Ieee80211BtmQueryReason::BroadcastDisassociations => 13,
            Ieee80211BtmQueryReason::BroadcastDeauthentications => 14,
            Ieee80211BtmQueryReason::PreviousTransitionFailed => 15,
            Ieee80211BtmQueryReason::LowRssi => 16,
            Ieee80211BtmQueryReason::RoamFromNonIeee80211System => 17,
            Ieee80211BtmQueryReason::ReceivedBssTransitionRequest => 18,
            Ieee80211BtmQueryReason::PreferredCandidateListIncluded => 19,
            Ieee80211BtmQueryReason::LeavingEss => 20,
            Ieee80211BtmQueryReason::Other(d) => d,
        }
    }
}

/// The Action field of a BSS Transition Management Query frame after its
/// Category and WNM Action fields (IEEE 802.11-2024 9.6.13.8,
/// `Figure 9-1274`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211BtmQuery {
    /// Dialog Token field.
    pub dialog_token: u8,
    /// BSS Transition Query Reason field.
    pub query_reason: Ieee80211BtmQueryReason,
    /// BSS Transition Candidate List Entries field: zero or more Neighbor
    /// Report elements.
    pub elements: Vec<Ieee80211Element>,
}

impl Ieee80211BtmQuery {
    /// WNM category (IEEE 802.11-2024 `Table 9-81`).
    pub const CATEGORY: u8 = 10;
    /// BSS Transition Management Query WNM Action (IEEE 802.11-2024
    /// `Table 9-536`).
    pub const ACTION: u8 = 6;

    /// A BSS Transition Management Query without candidate list entries.
    pub fn new(
        dialog_token: u8,
        query_reason: Ieee80211BtmQueryReason,
    ) -> Self {
        Self {
            dialog_token,
            query_reason,
            elements: Vec::new(),
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211BtmQuery {
    /// Parse the Action field after the Category and WNM Action fields.
    ///
    /// Fails when trailing octets do not hold a complete element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        if buf.len() < 2 {
            return Err(format!(
                "Invalid BSS Transition Management Query body, expecting at \
                 least Dialog Token and BSS Transition Query Reason, got \
                 {buf:?}"
            )
            .into());
        }
        let mut query = Self::new(buf[0], buf[1].into());
        query.elements = parse_complete_elements(&buf[2..])
            .context("Invalid BSS Transition Candidate List Entries field")?;
        Ok(query)
    }
}

impl Emitable for Ieee80211BtmQuery {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.dialog_token);
        append_u8(out, self.query_reason.into());
        for element in &self.elements {
            element.emit_nested(out)?;
        }
        Ok(())
    }
}

/// A BSS Transition Management Query frame (IEEE 802.11-2024 9.6.13.8).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ActionFrameBtmQuery {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Action field after the Category and WNM Action fields.
    pub query: Ieee80211BtmQuery,
}

impl Ieee80211ActionFrameBtmQuery {
    /// Create a BSS Transition Management Query frame.
    pub fn new(header: Ieee80211MgmtHeader, query: Ieee80211BtmQuery) -> Self {
        Self { header, query }
    }

    fn fixed(&self) -> Ieee80211ActionFrameFixed {
        Ieee80211ActionFrameFixed {
            header: self.header,
            category: Ieee80211BtmQuery::CATEGORY,
            action: Ieee80211BtmQuery::ACTION,
        }
    }
}

impl Emitable for Ieee80211ActionFrameBtmQuery {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_action_frame(&self.fixed(), &[], out)?;
        self.query.emit_nested(out)
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ActionFrameBtmQuery {
    /// Parse a full BSS Transition Management Query frame.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (fixed, body) = parse_action_frame(buf.as_ref())?;
        if fixed.category != Ieee80211BtmQuery::CATEGORY
            || fixed.action != Ieee80211BtmQuery::ACTION
        {
            return Err(DecodeError::from(
                "not a BSS Transition Management Query Action frame",
            ));
        }
        let query = Ieee80211BtmQuery::parse(body)
            .context("Invalid BSS Transition Management Query frame")?;
        Ok(Self::new(fixed.header, query))
    }
}
