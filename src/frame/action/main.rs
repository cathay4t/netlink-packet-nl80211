// SPDX-License-Identifier: MIT

//! IEEE 802.11 Action management frame parsing types.

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};

use super::{
    btm_query::{Ieee80211ActionFrameBtmQuery, Ieee80211BtmQuery},
    btm_request::{Ieee80211ActionFrameBtmRequest, Ieee80211BtmRequest},
    btm_response::{Ieee80211ActionFrameBtmResponse, Ieee80211BtmResponse},
    buffer::parse_action_frame,
    neighbor_report_request::{
        Ieee80211ActionFrameNeighborReportRequest,
        Ieee80211NeighborReportRequest,
    },
    neighbor_report_response::{
        Ieee80211ActionFrameNeighborReportResponse,
        Ieee80211NeighborReportResponse,
    },
    other::Ieee80211ActionFrameOther,
};
#[cfg(doc)]
use crate::Nl80211Attr;
use crate::{Ieee80211FrameType, Ieee80211FrameTypeMgmt, Ieee80211MgmtHeader};

/// A parsed IEEE 802.11 Action management frame (IEEE Std 802.11-2024
/// §9.3.3.13, Table 9-73).
///
/// Each modelled category/action pair is a typed variant carrying the full
/// 24-byte MAC header together with the parsed Action body. Unknown pairs
/// are preserved in [`Other`](Self::Other). When an Action category/action
/// pair is missing, please contribute a typed variant upstream instead of
/// hand-building frames; for one-off raw frames,
/// [`Ieee80211ActionFrameOther::new`] can be combined with
/// [`From`] to keep [`Self::Other`] explicit.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211ActionFrame {
    /// Radio Measurement Neighbor Report Request (category 5, action 4).
    NeighborReportRequest(Ieee80211ActionFrameNeighborReportRequest),
    /// Radio Measurement Neighbor Report Response (category 5, action 5).
    NeighborReportResponse(Ieee80211ActionFrameNeighborReportResponse),
    /// WNM BSS Transition Management Query (category 10, action 6).
    BtmQuery(Ieee80211ActionFrameBtmQuery),
    /// WNM BSS Transition Management Request (category 10, action 7).
    BtmRequest(Ieee80211ActionFrameBtmRequest),
    /// WNM BSS Transition Management Response (category 10, action 8).
    BtmResponse(Ieee80211ActionFrameBtmResponse),
    /// Any other category/action pair, with the raw body kept.
    Other(Ieee80211ActionFrameOther),
}

impl Ieee80211ActionFrame {
    /// Frame type of a management Action frame (`IEEE80211_STYPE_ACTION`),
    /// e.g. for [`Nl80211Attr::FrameType`] in `NL80211_CMD_REGISTER_FRAME`.
    pub const FRAME_TYPE: Ieee80211FrameType =
        Ieee80211FrameType::Management(Ieee80211FrameTypeMgmt::Action);

    /// The Action category octet.
    pub fn category(&self) -> u8 {
        match self {
            Self::NeighborReportRequest(_) => {
                Ieee80211NeighborReportRequest::CATEGORY
            }
            Self::NeighborReportResponse(_) => {
                Ieee80211NeighborReportResponse::CATEGORY
            }
            Self::BtmQuery(_) => Ieee80211BtmQuery::CATEGORY,
            Self::BtmRequest(_) => Ieee80211BtmRequest::CATEGORY,
            Self::BtmResponse(_) => Ieee80211BtmResponse::CATEGORY,
            Self::Other(frame) => frame.category,
        }
    }

    /// The Action code within the category.
    pub fn action(&self) -> u8 {
        match self {
            Self::NeighborReportRequest(_) => {
                Ieee80211NeighborReportRequest::ACTION
            }
            Self::NeighborReportResponse(_) => {
                Ieee80211NeighborReportResponse::ACTION
            }
            Self::BtmQuery(_) => Ieee80211BtmQuery::ACTION,
            Self::BtmRequest(_) => Ieee80211BtmRequest::ACTION,
            Self::BtmResponse(_) => Ieee80211BtmResponse::ACTION,
            Self::Other(frame) => frame.action,
        }
    }

    /// The MAC header.
    pub fn header(&self) -> &Ieee80211MgmtHeader {
        match self {
            Self::NeighborReportRequest(frame) => &frame.header,
            Self::NeighborReportResponse(frame) => &frame.header,
            Self::BtmQuery(frame) => &frame.header,
            Self::BtmRequest(frame) => &frame.header,
            Self::BtmResponse(frame) => &frame.header,
            Self::Other(frame) => &frame.header,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ActionFrame {
    /// Parse a full IEEE 802.11 Action management frame.
    ///
    /// Modelled category/action pairs are decoded into their typed variant;
    /// unknown pairs and malformed typed bodies fall back to
    /// [`Other`](Self::Other).
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let data = buf.as_ref();
        let (fixed, _) = parse_action_frame(data)?;
        let typed = match (fixed.category, fixed.action) {
            (
                Ieee80211NeighborReportRequest::CATEGORY,
                Ieee80211NeighborReportRequest::ACTION,
            ) => Ieee80211ActionFrameNeighborReportRequest::parse(data)
                .ok()
                .map(Self::NeighborReportRequest),
            (
                Ieee80211NeighborReportResponse::CATEGORY,
                Ieee80211NeighborReportResponse::ACTION,
            ) => Ieee80211ActionFrameNeighborReportResponse::parse(data)
                .ok()
                .map(Self::NeighborReportResponse),
            (Ieee80211BtmQuery::CATEGORY, Ieee80211BtmQuery::ACTION) => {
                Ieee80211ActionFrameBtmQuery::parse(data)
                    .ok()
                    .map(Self::BtmQuery)
            }
            (Ieee80211BtmRequest::CATEGORY, Ieee80211BtmRequest::ACTION) => {
                Ieee80211ActionFrameBtmRequest::parse(data)
                    .ok()
                    .map(Self::BtmRequest)
            }
            (Ieee80211BtmResponse::CATEGORY, Ieee80211BtmResponse::ACTION) => {
                Ieee80211ActionFrameBtmResponse::parse(data)
                    .ok()
                    .map(Self::BtmResponse)
            }
            _ => None,
        };
        match typed {
            Some(frame) => Ok(frame),
            None => Ok(Self::Other(Ieee80211ActionFrameOther::parse(data)?)),
        }
    }
}

impl Emitable for Ieee80211ActionFrame {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::NeighborReportRequest(frame) => frame.emit_nested(out),
            Self::NeighborReportResponse(frame) => frame.emit_nested(out),
            Self::BtmQuery(frame) => frame.emit_nested(out),
            Self::BtmRequest(frame) => frame.emit_nested(out),
            Self::BtmResponse(frame) => frame.emit_nested(out),
            Self::Other(frame) => frame.emit_nested(out),
        }
    }
}

impl From<Ieee80211ActionFrameNeighborReportRequest> for Ieee80211ActionFrame {
    fn from(frame: Ieee80211ActionFrameNeighborReportRequest) -> Self {
        Self::NeighborReportRequest(frame)
    }
}

impl From<Ieee80211ActionFrameNeighborReportResponse> for Ieee80211ActionFrame {
    fn from(frame: Ieee80211ActionFrameNeighborReportResponse) -> Self {
        Self::NeighborReportResponse(frame)
    }
}

impl From<Ieee80211ActionFrameBtmQuery> for Ieee80211ActionFrame {
    fn from(frame: Ieee80211ActionFrameBtmQuery) -> Self {
        Self::BtmQuery(frame)
    }
}

impl From<Ieee80211ActionFrameBtmRequest> for Ieee80211ActionFrame {
    fn from(frame: Ieee80211ActionFrameBtmRequest) -> Self {
        Self::BtmRequest(frame)
    }
}

impl From<Ieee80211ActionFrameBtmResponse> for Ieee80211ActionFrame {
    fn from(frame: Ieee80211ActionFrameBtmResponse) -> Self {
        Self::BtmResponse(frame)
    }
}

impl From<Ieee80211ActionFrameOther> for Ieee80211ActionFrame {
    fn from(frame: Ieee80211ActionFrameOther) -> Self {
        Self::Other(frame)
    }
}
