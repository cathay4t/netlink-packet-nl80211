// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::buffer::{
    emit_action_frame, parse_action_frame, Ieee80211ActionFrameFixed,
};
use crate::{
    element::parse_complete_elements, mac::ETH_ALEN,
    neighbor_report::neighbor_reports, Ieee80211Element,
    Ieee80211ElementNeighborReport, Ieee80211MgmtHeader,
};

/// BTM Status Code field of a BSS Transition Management Response frame
/// (IEEE 802.11-2024 `Table 9-539`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211BtmStatusCode {
    /// Accept: the STA transitions to the BSS of the Target BSSID field.
    Accept,
    /// Reject: unspecified reject reason.
    RejectUnspecified,
    /// Reject: insufficient Beacon or Probe Response frames received from
    /// all candidates.
    RejectInsufficientBeacon,
    /// Reject: insufficient available capacity from all candidates.
    RejectInsufficientCapacity,
    /// Reject: BSS termination undesired.
    RejectUndesired,
    /// Reject: BSS termination delay requested, by the number of minutes
    /// of [`Ieee80211BtmResponse::bss_termination_delay`].
    RejectDelayRequest,
    /// Reject: STA BSS Transition Candidate List provided.
    RejectStaCandidateListProvided,
    /// Reject: no suitable BSS transition candidates.
    RejectNoSuitableCandidates,
    /// Reject: leaving ESS.
    RejectLeavingEss,
    /// A reserved status code.
    Other(u8),
}

const WNM_BSS_TM_ACCEPT: u8 = 0;
const WNM_BSS_TM_REJECT_UNSPECIFIED: u8 = 1;
const WNM_BSS_TM_REJECT_INSUFFICIENT_BEACON: u8 = 2;
const WNM_BSS_TM_REJECT_INSUFFICIENT_CAPACITY: u8 = 3;
const WNM_BSS_TM_REJECT_UNDESIRED: u8 = 4;
const WNM_BSS_TM_REJECT_DELAY_REQUEST: u8 = 5;
const WNM_BSS_TM_REJECT_STA_CANDIDATE_LIST_PROVIDED: u8 = 6;
const WNM_BSS_TM_REJECT_NO_SUITABLE_CANDIDATES: u8 = 7;
const WNM_BSS_TM_REJECT_LEAVING_ESS: u8 = 8;

impl From<u8> for Ieee80211BtmStatusCode {
    fn from(d: u8) -> Self {
        match d {
            WNM_BSS_TM_ACCEPT => Self::Accept,
            WNM_BSS_TM_REJECT_UNSPECIFIED => Self::RejectUnspecified,
            WNM_BSS_TM_REJECT_INSUFFICIENT_BEACON => {
                Self::RejectInsufficientBeacon
            }
            WNM_BSS_TM_REJECT_INSUFFICIENT_CAPACITY => {
                Self::RejectInsufficientCapacity
            }
            WNM_BSS_TM_REJECT_UNDESIRED => Self::RejectUndesired,
            WNM_BSS_TM_REJECT_DELAY_REQUEST => Self::RejectDelayRequest,
            WNM_BSS_TM_REJECT_STA_CANDIDATE_LIST_PROVIDED => {
                Self::RejectStaCandidateListProvided
            }
            WNM_BSS_TM_REJECT_NO_SUITABLE_CANDIDATES => {
                Self::RejectNoSuitableCandidates
            }
            WNM_BSS_TM_REJECT_LEAVING_ESS => Self::RejectLeavingEss,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211BtmStatusCode> for u8 {
    fn from(v: Ieee80211BtmStatusCode) -> u8 {
        match v {
            Ieee80211BtmStatusCode::Accept => WNM_BSS_TM_ACCEPT,
            Ieee80211BtmStatusCode::RejectUnspecified => {
                WNM_BSS_TM_REJECT_UNSPECIFIED
            }
            Ieee80211BtmStatusCode::RejectInsufficientBeacon => {
                WNM_BSS_TM_REJECT_INSUFFICIENT_BEACON
            }
            Ieee80211BtmStatusCode::RejectInsufficientCapacity => {
                WNM_BSS_TM_REJECT_INSUFFICIENT_CAPACITY
            }
            Ieee80211BtmStatusCode::RejectUndesired => {
                WNM_BSS_TM_REJECT_UNDESIRED
            }
            Ieee80211BtmStatusCode::RejectDelayRequest => {
                WNM_BSS_TM_REJECT_DELAY_REQUEST
            }
            Ieee80211BtmStatusCode::RejectStaCandidateListProvided => {
                WNM_BSS_TM_REJECT_STA_CANDIDATE_LIST_PROVIDED
            }
            Ieee80211BtmStatusCode::RejectNoSuitableCandidates => {
                WNM_BSS_TM_REJECT_NO_SUITABLE_CANDIDATES
            }
            Ieee80211BtmStatusCode::RejectLeavingEss => {
                WNM_BSS_TM_REJECT_LEAVING_ESS
            }
            Ieee80211BtmStatusCode::Other(d) => d,
        }
    }
}

/// The fields of the BSS Transition Management Response frame Action field
/// between the WNM Action field and the Target BSSID field (IEEE
/// 802.11-2024 `Figure 9-1279`).
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct Ieee80211BtmResponseBuffer {
    dialog_token: u8,
    status: u8,
    bss_termination_delay: u8,
}

/// The Action field of a BSS Transition Management Response frame after
/// its Category and WNM Action fields (IEEE 802.11-2024 9.6.13.10,
/// `Figure 9-1279`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211BtmResponse {
    /// Dialog Token field, copied from the BSS Transition Management
    /// Request frame.
    pub dialog_token: u8,
    /// BTM Status Code field.
    pub status: Ieee80211BtmStatusCode,
    /// BSS Termination Delay field: the number of minutes the STA asks the
    /// BSS to delay its termination. Reserved unless [`Self::status`] is
    /// [`Ieee80211BtmStatusCode::RejectDelayRequest`].
    pub bss_termination_delay: u8,
    /// Target BSSID field: the BSSID of the BSS the STA transitions to,
    /// present if and only if [`Self::status`] is
    /// [`Ieee80211BtmStatusCode::Accept`]. wpa_supplicant sends six zero
    /// octets (an all-zero BSSID) when it has not picked the BSS yet.
    pub target_bssid: Option<[u8; ETH_ALEN]>,
    /// BSS Transition Candidate List Entries field: the Neighbor Report
    /// elements of the candidates the STA found, which [`Self::candidates`]
    /// lists, along with any other element the STA appends, such as the MBO
    /// element.
    pub elements: Vec<Ieee80211Element>,
}

impl Ieee80211BtmResponse {
    /// WNM category (IEEE 802.11-2024 `Table 9-81`).
    pub const CATEGORY: u8 = 10;
    /// BSS Transition Management Response WNM Action (IEEE 802.11-2024
    /// `Table 9-536`).
    pub const ACTION: u8 = 8;

    /// A BSS Transition Management Response without BSS Termination Delay
    /// or candidates.
    pub fn new(
        dialog_token: u8,
        status: Ieee80211BtmStatusCode,
        target_bssid: Option<[u8; ETH_ALEN]>,
    ) -> Self {
        Self {
            dialog_token,
            status,
            bss_termination_delay: 0,
            target_bssid,
            elements: Vec::new(),
        }
    }

    /// The BSS transition candidates: the Neighbor Report elements of
    /// [`Self::elements`].
    pub fn candidates(
        &self,
    ) -> impl Iterator<Item = &Ieee80211ElementNeighborReport> {
        neighbor_reports(&self.elements)
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211BtmResponse {
    /// Parse the Action field after the Category and WNM Action fields.
    ///
    /// Fails when an accepting response lacks the Target BSSID field, or
    /// when trailing octets do not hold a complete element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (fixed, mut rest) =
            Ieee80211BtmResponseBuffer::ref_from_prefix(buf).map_err(|_| {
                DecodeError::buffer_too_small(
                    buf.len(),
                    size_of::<Ieee80211BtmResponseBuffer>(),
                )
            })?;
        let target_bssid = if fixed.status == WNM_BSS_TM_ACCEPT {
            let (bssid, tail) = <[u8; ETH_ALEN]>::ref_from_prefix(rest)
                .map_err(|_| {
                    DecodeError::from(format!(
                        "Invalid Target BSSID field: expecting {ETH_ALEN} \
                         octets, got {rest:?}"
                    ))
                })?;
            rest = tail;
            Some(*bssid)
        } else {
            None
        };
        let mut response =
            Self::new(fixed.dialog_token, fixed.status.into(), target_bssid);
        response.bss_termination_delay = fixed.bss_termination_delay;
        response.elements = parse_complete_elements(rest)
            .context("Invalid BSS Transition Candidate List Entries field")?;
        Ok(response)
    }
}

impl Emitable for Ieee80211BtmResponse {
    /// Fails unless the Target BSSID field is present exactly when the
    /// status is [`Ieee80211BtmStatusCode::Accept`].
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let status = u8::from(self.status);
        if self.target_bssid.is_some() != (status == WNM_BSS_TM_ACCEPT) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "BSS Transition Management Response: the Target BSSID \
                     field is present if and only if the status is {:?}, got \
                     status {:?} and Target BSSID {:?}",
                    Ieee80211BtmStatusCode::Accept,
                    self.status,
                    self.target_bssid
                ),
            ));
        }
        let fixed = Ieee80211BtmResponseBuffer {
            dialog_token: self.dialog_token,
            status,
            bss_termination_delay: self.bss_termination_delay,
        };
        append_bytes(out, fixed.as_bytes());
        if let Some(bssid) = &self.target_bssid {
            append_bytes(out, bssid);
        }
        for element in &self.elements {
            element.emit_nested(out)?;
        }
        Ok(())
    }
}

/// A BSS Transition Management Response frame (IEEE 802.11-2024
/// 9.6.13.10).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ActionFrameBtmResponse {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Action field after the Category and WNM Action fields.
    pub response: Ieee80211BtmResponse,
}

impl Ieee80211ActionFrameBtmResponse {
    /// Create a BSS Transition Management Response frame.
    pub fn new(
        header: Ieee80211MgmtHeader,
        response: Ieee80211BtmResponse,
    ) -> Self {
        Self { header, response }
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
        emit_action_frame(&self.fixed(), &[], out)?;
        self.response.emit_nested(out)
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ActionFrameBtmResponse {
    /// Parse a full BSS Transition Management Response frame.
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
            .context("Invalid BSS Transition Management Response frame")?;
        Ok(Self::new(fixed.header, response))
    }
}
