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

/// The Action field of a Neighbor Report Request frame after its Category
/// and Radio Measurement Action fields (IEEE 802.11-2024 9.6.6.6,
/// `Figure 9-1189`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211NeighborReportRequest {
    /// Dialog Token field: a nonzero value, copied by the Neighbor Report
    /// Response frame.
    pub dialog_token: u8,
    /// The optional SSID, LCI Measurement Request, Location Civic
    /// Measurement Request and Neighbor DMG Request fields: an SSID element
    /// asking for the neighbors of that ESS instead of the ESS of the STA,
    /// and Measurement Request elements asking for LCI and location civic
    /// reports of each neighbor or for neighboring DMG APs.
    pub elements: Vec<Ieee80211Element>,
}

impl Ieee80211NeighborReportRequest {
    /// Radio Measurement category (IEEE 802.11-2024 `Table 9-81`).
    pub const CATEGORY: u8 = 5;
    /// Neighbor Report Request Radio Measurement Action (IEEE 802.11-2024
    /// `Table 9-470`).
    pub const ACTION: u8 = 4;

    /// A Neighbor Report Request for the ESS of the STA, without options.
    pub fn new(dialog_token: u8) -> Self {
        Self {
            dialog_token,
            elements: Vec::new(),
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211NeighborReportRequest {
    /// Parse the Action field after the Category and Radio Measurement
    /// Action fields.
    ///
    /// Fails when trailing octets do not hold a complete element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&dialog_token, rest) = buf
            .split_first()
            .ok_or_else(|| DecodeError::buffer_too_small(buf.len(), 1))?;
        let mut request = Self::new(dialog_token);
        request.elements = parse_complete_elements(rest)
            .context("Invalid Neighbor Report Request elements")?;
        Ok(request)
    }
}

impl Emitable for Ieee80211NeighborReportRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.dialog_token);
        for element in &self.elements {
            element.emit_nested(out)?;
        }
        Ok(())
    }
}

/// A Neighbor Report Request frame (IEEE 802.11-2024 9.6.6.6).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ActionFrameNeighborReportRequest {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Action field after the Category and Radio Measurement Action fields.
    pub request: Ieee80211NeighborReportRequest,
}

impl Ieee80211ActionFrameNeighborReportRequest {
    /// Create a Neighbor Report Request frame.
    pub fn new(
        header: Ieee80211MgmtHeader,
        request: Ieee80211NeighborReportRequest,
    ) -> Self {
        Self { header, request }
    }

    fn fixed(&self) -> Ieee80211ActionFrameFixed {
        Ieee80211ActionFrameFixed {
            header: self.header,
            category: Ieee80211NeighborReportRequest::CATEGORY,
            action: Ieee80211NeighborReportRequest::ACTION,
        }
    }
}

impl Emitable for Ieee80211ActionFrameNeighborReportRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_action_frame(&self.fixed(), &[], out)?;
        self.request.emit_nested(out)
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ActionFrameNeighborReportRequest
{
    /// Parse a full Neighbor Report Request frame.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (fixed, body) = parse_action_frame(buf.as_ref())?;
        if fixed.category != Ieee80211NeighborReportRequest::CATEGORY
            || fixed.action != Ieee80211NeighborReportRequest::ACTION
        {
            return Err(DecodeError::from(
                "not a Neighbor Report Request Action frame",
            ));
        }
        let request = Ieee80211NeighborReportRequest::parse(body)
            .context("Invalid Neighbor Report Request frame")?;
        Ok(Self::new(fixed.header, request))
    }
}
