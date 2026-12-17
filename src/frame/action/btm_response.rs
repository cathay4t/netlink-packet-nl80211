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
    element::parse_complete_elements, mac::ETH_ALEN, Ieee80211Element,
    Ieee80211ElementNeighborReport, Ieee80211MgmtHeader,
};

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
    /// BTM Status Code field (IEEE 802.11-2024 `Table 9-539`), such as
    /// [`Self::STATUS_ACCEPT`].
    pub status: u8,
    /// BSS Termination Delay field: the number of minutes the STA asks the
    /// BSS to delay its termination. Reserved unless the status is 5,
    /// "Reject - BSS termination delay requested".
    pub bss_termination_delay: u8,
    /// Target BSSID field: the BSSID of the BSS the STA transitions to,
    /// present if and only if [`Self::status`] is
    /// [`Self::STATUS_ACCEPT`]. wpa_supplicant sends zero octets when it
    /// has not picked the BSS yet.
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
    /// BTM Status Code: accept (IEEE 802.11-2024 `Table 9-539`).
    pub const STATUS_ACCEPT: u8 = 0;
    /// BTM Status Code: reject, unspecified reason (IEEE 802.11-2024
    /// `Table 9-539`).
    pub const STATUS_REJECT_UNSPECIFIED: u8 = 1;

    /// A BSS Transition Management Response without BSS Termination Delay
    /// or candidates.
    pub fn new(
        dialog_token: u8,
        status: u8,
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
        self.elements.iter().filter_map(|element| match element {
            Ieee80211Element::NeighborReport(report) => Some(report),
            _ => None,
        })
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
        let target_bssid = if fixed.status == Self::STATUS_ACCEPT {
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
            Self::new(fixed.dialog_token, fixed.status, target_bssid);
        response.bss_termination_delay = fixed.bss_termination_delay;
        response.elements = parse_complete_elements(rest)
            .context("Invalid BSS Transition Candidate List Entries field")?;
        Ok(response)
    }
}

impl Emitable for Ieee80211BtmResponse {
    /// Fails unless the Target BSSID field is present exactly when the
    /// status is [`Self::STATUS_ACCEPT`].
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.target_bssid.is_some() != (self.status == Self::STATUS_ACCEPT) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "BSS Transition Management Response: the Target BSSID \
                     field is present if and only if the status is {}, got \
                     status {} and Target BSSID {:?}",
                    Self::STATUS_ACCEPT,
                    self.status,
                    self.target_bssid
                ),
            ));
        }
        let fixed = Ieee80211BtmResponseBuffer {
            dialog_token: self.dialog_token,
            status: self.status,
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
