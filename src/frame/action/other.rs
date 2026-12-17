// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};

use super::buffer::{
    emit_action_frame, parse_action_frame, Ieee80211ActionFrameFixed,
};
use crate::Ieee80211MgmtHeader;

/// A parsed Action frame whose category/action is not modelled by
/// [`super::Ieee80211ActionFrame`], or whose typed body is malformed.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ActionFrameOther {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Action category octet.
    pub category: u8,
    /// Action code within the category.
    pub action: u8,
    /// Remaining Action body after the category and action octets.
    body: Vec<u8>,
}

impl Ieee80211ActionFrameOther {
    /// Create an unmodelled Action frame.
    ///
    /// This is an escape hatch for one-off frames; new category/action pairs
    /// should be contributed upstream as typed Action variants instead.
    pub fn new(
        header: Ieee80211MgmtHeader,
        category: u8,
        action: u8,
        body: Vec<u8>,
    ) -> Self {
        Self::from_fixed(
            Ieee80211ActionFrameFixed {
                header,
                category,
                action,
            },
            body,
        )
    }

    fn from_fixed(fixed: Ieee80211ActionFrameFixed, body: Vec<u8>) -> Self {
        Self {
            header: fixed.header,
            category: fixed.category,
            action: fixed.action,
            body,
        }
    }

    /// The Action body after the category and action octets.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    fn fixed(&self) -> Ieee80211ActionFrameFixed {
        Ieee80211ActionFrameFixed {
            header: self.header,
            category: self.category,
            action: self.action,
        }
    }
}

impl Emitable for Ieee80211ActionFrameOther {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_action_frame(&self.fixed(), &self.body, out);
        Ok(())
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ActionFrameOther {
    /// Parse a full IEEE 802.11 Action management frame, whatever its
    /// category and action.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (fixed, body) = parse_action_frame(buf.as_ref())?;
        Ok(Self::from_fixed(fixed, body.to_vec()))
    }
}
