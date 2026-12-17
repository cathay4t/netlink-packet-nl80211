// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};

use super::buffer::{
    emit_action_frame, parse_action_frame, Ieee80211ActionFrameFixed,
};
use crate::Ieee80211MgmtHeader;

/// A Neighbor Report Request action frame body (category, action, and
/// dialog token). iwd sends just the dialog token; a non-zero token is
/// required.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211NeighborReportRequest {
    /// Dialog token echoed by the Neighbor Report Response.
    pub dialog_token: u8,
}

impl Ieee80211NeighborReportRequest {
    /// Radio Measurement action category (802.11-2016 Table 9-42).
    pub const CATEGORY: u8 = 5;
    /// Radio Measurement action: Neighbor Report Request.
    pub const ACTION: u8 = 4;

    pub fn new(dialog_token: u8) -> Self {
        Self { dialog_token }
    }

    /// Parse the Action body after the category and action octets.
    pub fn parse(body: &[u8]) -> Option<Self> {
        Some(Self {
            dialog_token: *body.first()?,
        })
    }

    /// Build the action frame body (category, action, and dialog token).
    pub fn build(&self) -> Vec<u8> {
        vec![Self::CATEGORY, Self::ACTION, self.dialog_token]
    }
}

/// A full IEEE 802.11 Radio Measurement Neighbor Report Request Action
/// frame.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ActionFrameNeighborReportRequest {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Parsed Neighbor Report Request body.
    pub request: Ieee80211NeighborReportRequest,
    /// Raw Action body after the category and action octets.
    body: Vec<u8>,
}

impl Ieee80211ActionFrameNeighborReportRequest {
    /// Create a Neighbor Report Request Action frame.
    pub fn new(
        header: Ieee80211MgmtHeader,
        request: Ieee80211NeighborReportRequest,
    ) -> Self {
        Self::from_fixed(
            Ieee80211ActionFrameFixed {
                header,
                category: Ieee80211NeighborReportRequest::CATEGORY,
                action: Ieee80211NeighborReportRequest::ACTION,
            },
            vec![request.dialog_token],
            request,
        )
    }

    fn from_fixed(
        fixed: Ieee80211ActionFrameFixed,
        body: Vec<u8>,
        request: Ieee80211NeighborReportRequest,
    ) -> Self {
        Self {
            header: fixed.header,
            request,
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
            category: Ieee80211NeighborReportRequest::CATEGORY,
            action: Ieee80211NeighborReportRequest::ACTION,
        }
    }
}

impl Emitable for Ieee80211ActionFrameNeighborReportRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_action_frame(&self.fixed(), &self.body, out);
        Ok(())
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ActionFrameNeighborReportRequest
{
    /// Parse a full Neighbor Report Request Action frame.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (fixed, body) = parse_action_frame(buf.as_ref())?;
        if fixed.category != Ieee80211NeighborReportRequest::CATEGORY
            || fixed.action != Ieee80211NeighborReportRequest::ACTION
        {
            return Err(DecodeError::from(
                "not a Neighbor Report Request Action frame",
            ));
        }
        let request = Ieee80211NeighborReportRequest::parse(body).ok_or(
            DecodeError::from("Neighbor Report Request body too short"),
        )?;
        Ok(Self::from_fixed(fixed, body.to_vec(), request))
    }
}
