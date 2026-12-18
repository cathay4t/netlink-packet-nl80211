// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u8, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};

use super::buffer::{
    emit_action_frame, parse_action_frame, Ieee80211ActionFrameFixed,
};
use crate::{
    element::parse_complete_elements, neighbor_report::neighbor_reports,
    Ieee80211Element, Ieee80211ElementNeighborReport, Ieee80211MgmtHeader,
};

/// The Action field of a Neighbor Report Response frame after its Category
/// and Radio Measurement Action fields (IEEE 802.11-2024 9.6.6.7,
/// `Figure 9-1190`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211NeighborReportResponse {
    /// Dialog Token field: the value of the Neighbor Report Request frame,
    /// or 0 for an unsolicited response.
    pub dialog_token: u8,
    /// Neighbor Report Elements field: one Neighbor Report element per
    /// neighboring AP, which [`Self::neighbor_reports`] lists, possibly
    /// including the AP sending the frame. Empty when the AP knows no
    /// neighbor.
    pub elements: Vec<Ieee80211Element>,
}

impl Ieee80211NeighborReportResponse {
    /// Radio Measurement category (IEEE 802.11-2024 `Table 9-81`).
    pub const CATEGORY: u8 = 5;
    /// Neighbor Report Response Radio Measurement Action (IEEE 802.11-2024
    /// `Table 9-470`).
    pub const ACTION: u8 = 5;

    /// A Neighbor Report Response without Neighbor Report elements.
    pub fn new(dialog_token: u8) -> Self {
        Self {
            dialog_token,
            elements: Vec::new(),
        }
    }

    /// The Neighbor Report elements of [`Self::elements`].
    pub fn neighbor_reports(
        &self,
    ) -> impl Iterator<Item = &Ieee80211ElementNeighborReport> {
        neighbor_reports(&self.elements)
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211NeighborReportResponse {
    /// Parse the Action field after the Category and Radio Measurement
    /// Action fields.
    ///
    /// Fails when trailing octets do not hold a complete element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&dialog_token, rest) = buf
            .split_first()
            .ok_or_else(|| DecodeError::buffer_too_small(buf.len(), 1))?;
        let mut response = Self::new(dialog_token);
        response.elements = parse_complete_elements(rest)
            .context("Invalid Neighbor Report Elements field")?;
        Ok(response)
    }
}

impl Emitable for Ieee80211NeighborReportResponse {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.dialog_token);
        for element in &self.elements {
            element.emit_nested(out)?;
        }
        Ok(())
    }
}

/// A Neighbor Report Response frame (IEEE 802.11-2024 9.6.6.7).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ActionFrameNeighborReportResponse {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Action field after the Category and Radio Measurement Action fields.
    pub response: Ieee80211NeighborReportResponse,
}

impl Ieee80211ActionFrameNeighborReportResponse {
    /// Create a Neighbor Report Response frame.
    pub fn new(
        header: Ieee80211MgmtHeader,
        response: Ieee80211NeighborReportResponse,
    ) -> Self {
        Self { header, response }
    }

    fn fixed(&self) -> Ieee80211ActionFrameFixed {
        Ieee80211ActionFrameFixed {
            header: self.header,
            category: Ieee80211NeighborReportResponse::CATEGORY,
            action: Ieee80211NeighborReportResponse::ACTION,
        }
    }
}

impl Emitable for Ieee80211ActionFrameNeighborReportResponse {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_action_frame(&self.fixed(), &[], out)?;
        self.response.emit_nested(out)
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ActionFrameNeighborReportResponse
{
    /// Parse a full Neighbor Report Response frame.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (fixed, body) = parse_action_frame(buf.as_ref())?;
        if fixed.category != Ieee80211NeighborReportResponse::CATEGORY
            || fixed.action != Ieee80211NeighborReportResponse::ACTION
        {
            return Err(DecodeError::from(
                "not a Neighbor Report Response Action frame",
            ));
        }
        let response = Ieee80211NeighborReportResponse::parse(body)
            .context("Invalid Neighbor Report Response frame")?;
        Ok(Self::new(fixed.header, response))
    }
}
