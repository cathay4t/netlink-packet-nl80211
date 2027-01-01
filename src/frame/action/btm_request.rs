// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, append_u8, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Parseable,
};
use zerocopy::{
    byteorder::little_endian::U16, FromBytes, Immutable, IntoBytes,
    KnownLayout, Unaligned,
};

use super::buffer::{
    emit_action_frame, parse_action_frame, Ieee80211ActionFrameFixed,
};
use crate::{
    element::{parse_complete_elements, Ieee80211ElementBuffer},
    neighbor_report::{neighbor_reports, SUBELEMENT_BSS_TERMINATION_DURATION},
    Ieee80211BssTerminationDuration, Ieee80211Element,
    Ieee80211ElementNeighborReport, Ieee80211MgmtHeader,
    Ieee80211NeighborReportSubelement,
};

bitflags::bitflags! {
    /// Request Mode field of the BSS Transition Management Request frame
    /// (IEEE 802.11-2024 `Figure 9-1276`, amended by IEEE 802.11be-2024).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct Ieee80211BtmRequestMode: u8 {
        /// Preferred Candidate List Included (B0): the BSS Transition
        /// Candidate List Entries field is a preferred candidate list,
        /// which the receiving STA is expected to process.
        const PreferredCandidateListIncluded = 1 << 0;
        /// Abridged (B1): every BSS missing from the BSS Transition
        /// Candidate List Entries field has a preference of 0.
        const Abridged = 1 << 1;
        /// Disassociation Imminent (B2): the AP disassociates the STA when
        /// the Disassociation Timer expires.
        const DisassociationImminent = 1 << 2;
        /// BSS Termination Included (B3): the BSS is shutting down, and the
        /// BSS Termination Duration field is present.
        const BssTerminationIncluded = 1 << 3;
        /// ESS Disassociation Imminent (B4): the STA is to be disassociated
        /// from the ESS, and the Session Information URL field is present.
        const EssDisassociationImminent = 1 << 4;
        /// Link Removal Imminent (B5): the link of the AP sending the frame
        /// is being removed from its AP MLD (IEEE 802.11be-2024
        /// `Table 9-538a`).
        const LinkRemovalImminent = 1 << 5;
        const _ = !0;
    }
}

/// The fields of the BSS Transition Management Request frame Action field
/// between the WNM Action field and the optional fields (IEEE 802.11-2024
/// `Figure 9-1275`).
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct Ieee80211BtmRequestBuffer {
    dialog_token: u8,
    request_mode: u8,
    disassoc_timer: U16,
    validity_interval: u8,
}

/// The Action field of a BSS Transition Management Request frame after its
/// Category and WNM Action fields (IEEE 802.11-2024 9.6.13.9,
/// `Figure 9-1275`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211BtmRequest {
    /// Dialog Token field: the token of the BSS Transition Management Query
    /// frame the request answers, or a non-zero value chosen by the AP.
    pub dialog_token: u8,
    /// Request Mode field.
    pub request_mode: Ieee80211BtmRequestMode,
    /// Disassociation Timer field: the number of TBTTs until the AP sends a
    /// Disassociation frame to the STA, 0 when not determined. Reserved
    /// unless [`Ieee80211BtmRequestMode::DisassociationImminent`] is set.
    pub disassoc_timer: u16,
    /// Validity Interval field: the number of TBTTs until the BSS
    /// transition candidate list is no longer valid. 0 is reserved.
    pub validity_interval: u8,
    /// BSS Termination Duration field, present if and only if
    /// [`Ieee80211BtmRequestMode::BssTerminationIncluded`] is set.
    pub bss_termination_duration: Option<Ieee80211BssTerminationDuration>,
    /// The URL field of the Session Information URL field, present if and
    /// only if [`Ieee80211BtmRequestMode::EssDisassociationImminent`] is
    /// set. Empty when the URL Length field is 0.
    pub session_info_url: Option<Vec<u8>>,
    /// BSS Transition Candidate List Entries field: the Neighbor Report
    /// elements of the candidates, which [`Self::candidates`] lists, along
    /// with any other element the AP appends, such as the MBO element.
    pub elements: Vec<Ieee80211Element>,
}

impl Ieee80211BtmRequest {
    /// WNM category (IEEE 802.11-2024 `Table 9-81`).
    pub const CATEGORY: u8 = 10;
    /// BSS Transition Management Request WNM Action (IEEE 802.11-2024
    /// `Table 9-536`; note: action 6 is the BTM *Query*).
    pub const ACTION: u8 = 7;

    /// A BSS Transition Management Request without optional fields or
    /// candidates. An optional field added later needs its
    /// [`Self::request_mode`] bit.
    pub fn new(
        dialog_token: u8,
        request_mode: Ieee80211BtmRequestMode,
        disassoc_timer: u16,
        validity_interval: u8,
    ) -> Self {
        Self {
            dialog_token,
            request_mode,
            disassoc_timer,
            validity_interval,
            bss_termination_duration: None,
            session_info_url: None,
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

    /// Fail unless an optional field is `present` exactly when the
    /// Request Mode bit `flag` announcing it is set.
    fn check_announced(
        &self,
        flag: Ieee80211BtmRequestMode,
        present: bool,
        field: &str,
    ) -> Result<(), EncodeError> {
        if self.request_mode.contains(flag) == present {
            return Ok(());
        }
        let message = if present {
            format!(
                "BSS Transition Management Request: the {field} field is \
                 present but the {flag:?} bit of the Request Mode field is \
                 clear ({:?})",
                self.request_mode
            )
        } else {
            format!(
                "BSS Transition Management Request: the {flag:?} bit of the \
                 Request Mode field is set but the {field} field is missing \
                 ({:?})",
                self.request_mode
            )
        };
        Err(EncodeError::new(EncodeErrorKind::InvalidValue, message))
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211BtmRequest {
    /// Parse the Action field after the Category and WNM Action fields.
    ///
    /// Fails when an optional field the Request Mode field announces is
    /// incomplete, or when trailing octets do not hold a complete element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (fixed, mut rest) = Ieee80211BtmRequestBuffer::ref_from_prefix(buf)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    buf.len(),
                    size_of::<Ieee80211BtmRequestBuffer>(),
                )
            })?;
        let mut request = Self::new(
            fixed.dialog_token,
            Ieee80211BtmRequestMode::from_bits_retain(fixed.request_mode),
            fixed.disassoc_timer.get(),
            fixed.validity_interval,
        );

        if request
            .request_mode
            .contains(Ieee80211BtmRequestMode::BssTerminationIncluded)
        {
            let (header, data) = Ieee80211ElementBuffer::split(rest)
                .context("Invalid BSS Termination Duration field")?;
            if header.element_id != SUBELEMENT_BSS_TERMINATION_DURATION {
                return Err(DecodeError::from(format!(
                    "Invalid BSS Termination Duration field: subelement {} \
                     instead of {SUBELEMENT_BSS_TERMINATION_DURATION}",
                    header.element_id
                )));
            }
            request.bss_termination_duration =
                Some(Ieee80211BssTerminationDuration::parse(data)?);
            rest = &rest[header.buffer_len()..];
        }

        if request
            .request_mode
            .contains(Ieee80211BtmRequestMode::EssDisassociationImminent)
        {
            let (url_len, tail) = rest.split_first().ok_or_else(|| {
                DecodeError::from(
                    "Invalid Session Information URL field: no URL Length \
                     field",
                )
            })?;
            let url = tail.get(..usize::from(*url_len)).ok_or_else(|| {
                DecodeError::from(format!(
                    "Invalid Session Information URL field: the URL Length \
                     field says {url_len} octets, but only {} follow",
                    tail.len()
                ))
            })?;
            request.session_info_url = Some(url.to_vec());
            rest = &tail[url.len()..];
        }

        request.elements = parse_complete_elements(rest)
            .context("Invalid BSS Transition Candidate List Entries field")?;
        Ok(request)
    }
}

impl Emitable for Ieee80211BtmRequest {
    /// Fails when an optional field is present without its Request Mode
    /// bit or is missing with it, or when the URL is longer than the 255
    /// octets its URL Length field holds.
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.check_announced(
            Ieee80211BtmRequestMode::BssTerminationIncluded,
            self.bss_termination_duration.is_some(),
            "BSS Termination Duration",
        )?;
        self.check_announced(
            Ieee80211BtmRequestMode::EssDisassociationImminent,
            self.session_info_url.is_some(),
            "Session Information URL",
        )?;
        let fixed = Ieee80211BtmRequestBuffer {
            dialog_token: self.dialog_token,
            request_mode: self.request_mode.bits(),
            disassoc_timer: U16::new(self.disassoc_timer),
            validity_interval: self.validity_interval,
        };
        append_bytes(out, fixed.as_bytes());
        if let Some(duration) = self.bss_termination_duration {
            Ieee80211NeighborReportSubelement::BssTerminationDuration(duration)
                .emit_nested(out)?;
        }
        if let Some(url) = &self.session_info_url {
            let url_len = u8::try_from(url.len()).map_err(|_| {
                EncodeError::too_large(format!(
                    "Session Information URL of {} octets does not fit in its \
                     URL Length field",
                    url.len()
                ))
            })?;
            append_u8(out, url_len);
            append_bytes(out, url);
        }
        for element in &self.elements {
            element.emit_nested(out)?;
        }
        Ok(())
    }
}

/// A BSS Transition Management Request frame (IEEE 802.11-2024 9.6.13.9).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ActionFrameBtmRequest {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Action field after the Category and WNM Action fields.
    pub request: Ieee80211BtmRequest,
}

impl Ieee80211ActionFrameBtmRequest {
    /// Create a BSS Transition Management Request frame.
    pub fn new(
        header: Ieee80211MgmtHeader,
        request: Ieee80211BtmRequest,
    ) -> Self {
        Self { header, request }
    }

    fn fixed(&self) -> Ieee80211ActionFrameFixed {
        Ieee80211ActionFrameFixed {
            header: self.header,
            category: Ieee80211BtmRequest::CATEGORY,
            action: Ieee80211BtmRequest::ACTION,
        }
    }
}

impl Emitable for Ieee80211ActionFrameBtmRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_action_frame(&self.fixed(), &[], out)?;
        self.request.emit_nested(out)
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ActionFrameBtmRequest {
    /// Parse a full BSS Transition Management Request frame.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (fixed, body) = parse_action_frame(buf.as_ref())?;
        if fixed.category != Ieee80211BtmRequest::CATEGORY
            || fixed.action != Ieee80211BtmRequest::ACTION
        {
            return Err(DecodeError::from(
                "not a BSS Transition Management Request Action frame",
            ));
        }
        let request = Ieee80211BtmRequest::parse(body)
            .context("Invalid BSS Transition Management Request frame")?;
        Ok(Self::new(fixed.header, request))
    }
}
