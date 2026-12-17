// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};

use super::buffer::{
    emit_auth_frame, parse_auth_frame, Ieee80211AuthFrameFixed,
};
use crate::{Ieee80211MgmtHeader, Ieee80211StatusCode};

/// `WLAN_AUTH_SAE` (3): Simultaneous Authentication of Equals.
pub(crate) const WLAN_AUTH_SAE: u16 = 3;

/// A parsed or buildable IEEE 802.11 SAE Authentication management frame
/// (IEEE Std 802.11-2024 Table 9-71: algorithm 3).
///
/// Transaction 1 carries the SAE commit body and transaction 2 carries the
/// SAE confirm body.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211AuthFrameSae {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Authentication transaction sequence number (1 = commit, 2 = confirm).
    pub transaction: u16,
    /// IEEE 802.11 status code.
    pub status_code: Ieee80211StatusCode,
    /// Remaining SAE commit / confirm body after the fixed fields.
    payload: Vec<u8>,
}

impl Ieee80211AuthFrameSae {
    /// Create an SAE Authentication frame.
    pub fn new(
        header: Ieee80211MgmtHeader,
        transaction: u16,
        status_code: Ieee80211StatusCode,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            header,
            transaction,
            status_code,
            payload,
        }
    }

    /// The SAE commit / confirm body, i.e. the frame body after the
    /// authentication algorithm, transaction sequence number and status
    /// code.
    pub fn body(&self) -> &[u8] {
        &self.payload
    }

    fn from_fixed(fixed: Ieee80211AuthFrameFixed, payload: Vec<u8>) -> Self {
        Self {
            header: fixed.header,
            transaction: fixed.transaction,
            status_code: fixed.status_code,
            payload,
        }
    }

    fn fixed(&self) -> Ieee80211AuthFrameFixed {
        Ieee80211AuthFrameFixed {
            header: self.header,
            auth_alg: WLAN_AUTH_SAE,
            transaction: self.transaction,
            status_code: self.status_code,
        }
    }
}

impl Emitable for Ieee80211AuthFrameSae {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_auth_frame(&self.fixed(), &self.payload, out);
        Ok(())
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211AuthFrameSae {
    /// Parse a full IEEE 802.11 SAE Authentication management frame.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (fixed, payload) =
            parse_auth_frame(buf.as_ref(), Some(WLAN_AUTH_SAE))?;
        Ok(Self::from_fixed(fixed, payload.to_vec()))
    }
}
