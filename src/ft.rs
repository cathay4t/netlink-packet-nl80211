// SPDX-License-Identifier: MIT

//! The elements of Fast BSS Transition (FT): the Mobility Domain element and
//! the Fast BSS Transition element (IEEE 802.11-2024 9.4.2.45 and 9.4.2.46).

use netlink_packet_core::{
    append_bytes, append_u8, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Parseable, ParseableParametrized,
};

use crate::{
    bytes::append_u16_le,
    eapol::{check_key_id, KEY_ID_MASK},
    element::Ieee80211ElementBuffer,
    mac::ETH_ALEN,
    Ieee80211AkmSuite, Ieee80211Oci,
};

/// Octets of the body of the Mobility Domain element: the MDID and FT
/// Capability and Policy fields.
const MDE_LEN: usize = 3;

/// Octets of the MIC Control field of the FTE.
const FTE_MIC_CONTROL_LEN: usize = 2;
/// Octets of the ANonce field and of the SNonce field of the FTE.
const FTE_NONCE_LEN: usize = 32;
/// RSNXE Used subfield of the first octet of the MIC Control field.
const FTE_RSNXE_USED: u8 = 1 << 0;
/// MIC Length subfield of the first octet of the MIC Control field.
const FTE_MIC_LENGTH_SHIFT: u32 = 1;
const FTE_MIC_LENGTH_MASK: u8 = 0b111;
const FTE_MIC_LENGTH_16: u8 = 0;
const FTE_MIC_LENGTH_24: u8 = 1;
const FTE_MIC_LENGTH_32: u8 = 2;

const FT_SUBELEMENT_R1KH_ID: u8 = 1;
const FT_SUBELEMENT_GTK: u8 = 2;
const FT_SUBELEMENT_R0KH_ID: u8 = 3;
const FT_SUBELEMENT_IGTK: u8 = 4;
const FT_SUBELEMENT_OCI: u8 = 5;
const FT_SUBELEMENT_BIGTK: u8 = 6;
/// Octets of the Key Info, Key Length and RSC fields of the GTK subelement.
const FT_GTK_HEADER_LEN: usize = 11;
/// Octets of the Key ID, IPN and Key Length fields of the IGTK and BIGTK
/// subelements.
const FT_MGMT_KEY_HEADER_LEN: usize = 9;

// IEEE 802.11-2024 13.8.5 and 12.7.2: pad to at least two 8-octet
// blocks, then account for the extra block added by the key wrap.
fn check_wrapped_key(key_len: u8, wrapped_len: usize) -> Result<(), String> {
    let padded_len = usize::from(key_len).max(16).next_multiple_of(8);
    if key_len == 0 || padded_len > 32 || wrapped_len != padded_len + 8 {
        return Err(format!(
            "Invalid FTE key length {key_len} with {wrapped_len} wrapped \
             octets"
        ));
    }
    Ok(())
}

bitflags::bitflags! {
    /// FT Capability and Policy field of the Mobility Domain element (IEEE
    /// 802.11-2024 `Figure 9-435`).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211FtCapabilities: u8 {
        /// Fast BSS Transition over DS: the AP accepts the FT protocol
        /// over the distribution system.
        const FtOverDs = 1 << 0;
        /// Resource Request Protocol Capability.
        const ResourceRequestProtocol = 1 << 1;
        const _ = !0;
    }
}

/// Mobility Domain element (MDE), IEEE 802.11-2024 9.4.2.45: the mobility
/// domain of an AP and its FT capability and policy.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211ElementMobilityDomain {
    /// MDID field: the identifier of the mobility domain.
    pub mdid: u16,
    /// FT Capability and Policy field.
    pub ft_capabilities: Ieee80211FtCapabilities,
}

impl Ieee80211ElementMobilityDomain {
    pub fn new(mdid: u16, ft_capabilities: Ieee80211FtCapabilities) -> Self {
        Self {
            mdid,
            ft_capabilities,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementMobilityDomain {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let [mdid0, mdid1, ft_capabilities] = <[u8; MDE_LEN]>::try_from(buf)
            .map_err(|_| {
                DecodeError::from(format!(
                    "Invalid Mobility Domain element, expecting {MDE_LEN} \
                     octets, got {buf:?}"
                ))
            })?;
        Ok(Self::new(
            u16::from_le_bytes([mdid0, mdid1]),
            Ieee80211FtCapabilities::from_bits_retain(ft_capabilities),
        ))
    }
}

impl Emitable for Ieee80211ElementMobilityDomain {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16_le(out, self.mdid);
        append_u8(out, self.ft_capabilities.bits());
        Ok(())
    }
}

/// MIC Length subfield of the MIC Control field of the FTE (IEEE
/// 802.11-2024 `Table 9-220`).
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211FtMicLength {
    /// A 16-octet MIC field.
    #[default]
    Octets16,
    /// A 24-octet MIC field.
    Octets24,
    /// A 32-octet MIC field.
    Octets32,
    /// A reserved value.
    Other(u8),
}

impl Ieee80211FtMicLength {
    /// Octets of the MIC field, `None` for a reserved value.
    fn octets(self) -> Option<usize> {
        match self {
            Self::Octets16 => Some(16),
            Self::Octets24 => Some(24),
            Self::Octets32 => Some(32),
            Self::Other(_) => None,
        }
    }
}

impl From<u8> for Ieee80211FtMicLength {
    fn from(d: u8) -> Self {
        match d {
            FTE_MIC_LENGTH_16 => Self::Octets16,
            FTE_MIC_LENGTH_24 => Self::Octets24,
            FTE_MIC_LENGTH_32 => Self::Octets32,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211FtMicLength> for u8 {
    fn from(v: Ieee80211FtMicLength) -> u8 {
        match v {
            Ieee80211FtMicLength::Octets16 => FTE_MIC_LENGTH_16,
            Ieee80211FtMicLength::Octets24 => FTE_MIC_LENGTH_24,
            Ieee80211FtMicLength::Octets32 => FTE_MIC_LENGTH_32,
            Ieee80211FtMicLength::Other(d) => d,
        }
    }
}

/// Octets of the MIC field of the FTE for an FT AKM whose MIC size does not
/// depend on the MIC Length subfield (IEEE 802.11-2024 `Table 12-11`).
fn akm_mic_len(akm: Ieee80211AkmSuite) -> Option<usize> {
    match akm {
        Ieee80211AkmSuite::FtIeee8021x
        | Ieee80211AkmSuite::FtPsk
        | Ieee80211AkmSuite::FtSae
        | Ieee80211AkmSuite::FtFilsSha256AesSiv256OrIeee8021x => Some(16),
        Ieee80211AkmSuite::FtIeee8021xSha384SuiteB
        | Ieee80211AkmSuite::FtFilsSha384AesSiv512OrIeee8021x
        | Ieee80211AkmSuite::FtPskSha384
        | Ieee80211AkmSuite::FtIeee8021xSha384 => Some(24),
        _ => None,
    }
}

/// A negotiated AKM takes precedence over the suites advertised in an RSNE.
#[derive(Default)]
pub(crate) enum FtAkm {
    #[default]
    Unspecified,
    Negotiated(Ieee80211AkmSuite),
    Inferred(Ieee80211AkmSuite),
    Ambiguous,
}

impl FtAkm {
    pub(crate) fn update(&mut self, suites: &[Ieee80211AkmSuite]) {
        if matches!(self, Self::Negotiated(_)) {
            return;
        }
        let Some((&first, rest)) = suites.split_first() else {
            *self = Self::Unspecified;
            return;
        };
        let size = akm_mic_len(first);
        *self = if rest.iter().all(|&suite| {
            suite == first || (size.is_some() && akm_mic_len(suite) == size)
        }) {
            Self::Inferred(first)
        } else {
            Self::Ambiguous
        };
    }
}

/// Fast BSS Transition element (FTE), IEEE 802.11-2024 9.4.2.46: the MIC,
/// nonces and key holder identifiers of the FT authentication sequence.
///
/// The size of the MIC field depends on the negotiated AKM (IEEE
/// 802.11-2024 `Table 12-11`); the MIC Length subfield gives it only for
/// AKM 00-0F-AC:25 and is reserved for the other AKMs, although hostapd and
/// wpa_supplicant 2.11 set it for every AKM. [`Parseable`] takes the size
/// from the MIC Length subfield, [`ParseableParametrized`] from the AKM it
/// is given. [`Ieee80211Elements`](crate::Ieee80211Elements) and
/// [`Ieee80211KeyData`](crate::Ieee80211KeyData) use the supplied AKM or
/// infer the size from the preceding RSNE when its suites agree. Otherwise
/// they keep the FTE as [`Ieee80211Element::Other`](crate::Ieee80211Element::Other).
///
/// The reserved bits of the MIC Control field are not kept.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ElementFastBssTransition {
    /// RSNXE Used subfield of the MIC Control field.
    pub rsnxe_used: bool,
    /// MIC Length subfield of the MIC Control field.
    pub mic_length: Ieee80211FtMicLength,
    /// Element Count subfield of the MIC Control field: the number of
    /// elements protected by the MIC, 0 when the MIC field is zero.
    pub element_count: u8,
    /// MIC field.
    pub mic: Vec<u8>,
    /// ANonce field, chosen by the R1KH.
    pub anonce: [u8; FTE_NONCE_LEN],
    /// SNonce field, chosen by the S1KH.
    pub snonce: [u8; FTE_NONCE_LEN],
    /// Optional Parameter(s) field, in wire order.
    pub subelements: Vec<Ieee80211FtSubelement>,
}

impl Default for Ieee80211ElementFastBssTransition {
    fn default() -> Self {
        Self {
            rsnxe_used: false,
            mic_length: Ieee80211FtMicLength::Octets16,
            element_count: 0,
            mic: vec![0; 16],
            anonce: [0; FTE_NONCE_LEN],
            snonce: [0; FTE_NONCE_LEN],
            subelements: Vec::new(),
        }
    }
}

impl Ieee80211ElementFastBssTransition {
    /// An FTE with a zero 16-octet MIC, zero nonces and no subelements.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse an FTE body whose MIC field is `mic_len` octets long, or as
    /// long as the MIC Length subfield says when `mic_len` is `None`.
    fn parse_with_mic_len(
        buf: &[u8],
        mic_len: Option<usize>,
    ) -> Result<Self, DecodeError> {
        let (&[control, element_count], rest) = buf
            .split_first_chunk::<FTE_MIC_CONTROL_LEN>()
            .ok_or_else(|| {
                DecodeError::buffer_too_small(buf.len(), FTE_MIC_CONTROL_LEN)
            })?;
        let mic_length = Ieee80211FtMicLength::from(
            (control >> FTE_MIC_LENGTH_SHIFT) & FTE_MIC_LENGTH_MASK,
        );
        let mic_len = mic_len.or(mic_length.octets()).ok_or_else(|| {
            DecodeError::from(format!(
                "Reserved MIC Length {} in the MIC Control field of the FTE",
                u8::from(mic_length)
            ))
        })?;
        let truncated = || {
            DecodeError::from(format!(
                "Truncated FTE: expecting at least {} octets with a \
                 {mic_len}-octet MIC, got {buf:?}",
                FTE_MIC_CONTROL_LEN + mic_len + 2 * FTE_NONCE_LEN,
            ))
        };
        if rest.len() < mic_len {
            return Err(truncated());
        }
        let (mic, rest) = rest.split_at(mic_len);
        let (anonce, rest) = rest
            .split_first_chunk::<FTE_NONCE_LEN>()
            .ok_or_else(truncated)?;
        let (snonce, subelements) = rest
            .split_first_chunk::<FTE_NONCE_LEN>()
            .ok_or_else(truncated)?;
        Ok(Self {
            rsnxe_used: control & FTE_RSNXE_USED != 0,
            mic_length,
            element_count,
            mic: mic.to_vec(),
            anonce: *anonce,
            snonce: *snonce,
            subelements: parse_subelements(subelements)?,
        })
    }
}

fn parse_subelements(
    mut buf: &[u8],
) -> Result<Vec<Ieee80211FtSubelement>, DecodeError> {
    let mut subelements = Vec::new();
    while !buf.is_empty() {
        let (header, data) = Ieee80211ElementBuffer::split(buf)
            .context("Invalid subelement in the FTE")?;
        subelements
            .push(Ieee80211FtSubelement::parse_data(header.element_id, data));
        buf = &buf[header.buffer_len()..];
    }
    Ok(subelements)
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ElementFastBssTransition
{
    /// Parse an FTE body whose MIC size is given by the MIC Length subfield.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        Self::parse_with_mic_len(buf.as_ref(), None)
    }
}

impl<T: AsRef<[u8]> + ?Sized> ParseableParametrized<T, Ieee80211AkmSuite>
    for Ieee80211ElementFastBssTransition
{
    /// Parse an FTE body sent with `akm` as the negotiated AKM. The MIC
    /// Length subfield gives the MIC size only for AKMs that `Table 12-11`
    /// does not tie to a single MIC size.
    fn parse_with_param(
        buf: &T,
        akm: Ieee80211AkmSuite,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_mic_len(buf.as_ref(), akm_mic_len(akm))
    }
}

impl Emitable for Ieee80211ElementFastBssTransition {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        // The MIC Length subfield is reserved for fixed-size FT AKMs.
        if !matches!(self.mic.len(), 16 | 24 | 32) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("Invalid FTE MIC length {}", self.mic.len()),
            ));
        }
        let mic_length = u8::from(self.mic_length);
        if mic_length & !FTE_MIC_LENGTH_MASK != 0 {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "MIC Length {mic_length} does not fit in the 3-bit MIC \
                     Length subfield"
                ),
            ));
        }
        let mut control = mic_length << FTE_MIC_LENGTH_SHIFT;
        if self.rsnxe_used {
            control |= FTE_RSNXE_USED;
        }
        append_u8(out, control);
        append_u8(out, self.element_count);
        append_bytes(out, &self.mic);
        append_bytes(out, &self.anonce);
        append_bytes(out, &self.snonce);
        for subelement in &self.subelements {
            subelement.emit_nested(out)?;
        }
        Ok(())
    }
}

/// A subelement of the Optional Parameter(s) field of the FTE (IEEE
/// 802.11-2024 `Table 9-221`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211FtSubelement {
    /// R1KH-ID subelement: the identifier of the R1KH, a MAC address.
    R1khId([u8; ETH_ALEN]),
    /// GTK subelement.
    Gtk(Ieee80211FtGtkSubelement),
    /// R0KH-ID subelement: the identifier of the R0KH, 1 to 48 octets.
    R0khId(Vec<u8>),
    /// IGTK subelement.
    Igtk(Ieee80211FtMgmtKeySubelement),
    /// OCI subelement without the OCT fields. An OCI subelement with the
    /// OCT fields is kept as [`Self::Other`].
    Oci(Ieee80211Oci),
    /// BIGTK subelement.
    Bigtk(Ieee80211FtMgmtKeySubelement),
    /// An unknown or malformed subelement: its Subelement ID and Data.
    Other(u8, Vec<u8>),
}

impl Ieee80211FtSubelement {
    fn parse_data(id: u8, data: &[u8]) -> Self {
        let subelement = match id {
            FT_SUBELEMENT_R1KH_ID => {
                <[u8; ETH_ALEN]>::try_from(data).ok().map(Self::R1khId)
            }
            FT_SUBELEMENT_GTK => {
                Ieee80211FtGtkSubelement::parse(data).ok().map(Self::Gtk)
            }
            FT_SUBELEMENT_R0KH_ID => Some(Self::R0khId(data.to_vec())),
            FT_SUBELEMENT_IGTK => Ieee80211FtMgmtKeySubelement::parse(data)
                .ok()
                .map(Self::Igtk),
            FT_SUBELEMENT_OCI => Ieee80211Oci::parse(data).ok().map(Self::Oci),
            FT_SUBELEMENT_BIGTK => Ieee80211FtMgmtKeySubelement::parse(data)
                .ok()
                .map(Self::Bigtk),
            _ => None,
        };
        subelement
            .filter(Self::valid_for_id)
            .unwrap_or_else(|| Self::Other(id, data.to_vec()))
    }

    fn valid_for_id(&self) -> bool {
        match self {
            Self::R0khId(v) => (1..=48).contains(&v.len()),
            Self::Igtk(v) => matches!(v.key_id, 4 | 5),
            Self::Bigtk(v) => matches!(v.key_id, 6 | 7),
            _ => true,
        }
    }

    fn id(&self) -> u8 {
        match self {
            Self::R1khId(_) => FT_SUBELEMENT_R1KH_ID,
            Self::Gtk(_) => FT_SUBELEMENT_GTK,
            Self::R0khId(_) => FT_SUBELEMENT_R0KH_ID,
            Self::Igtk(_) => FT_SUBELEMENT_IGTK,
            Self::Oci(_) => FT_SUBELEMENT_OCI,
            Self::Bigtk(_) => FT_SUBELEMENT_BIGTK,
            Self::Other(id, _) => *id,
        }
    }

    /// Octets of the Data field.
    fn data_len(&self) -> usize {
        match self {
            Self::R1khId(v) => v.len(),
            Self::Gtk(v) => FT_GTK_HEADER_LEN + v.wrapped_key.len(),
            Self::R0khId(v) | Self::Other(_, v) => v.len(),
            Self::Igtk(v) | Self::Bigtk(v) => {
                FT_MGMT_KEY_HEADER_LEN + v.wrapped_key.len()
            }
            Self::Oci(v) => v.buffer_len(),
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211FtSubelement {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (header, data) = Ieee80211ElementBuffer::split(buf.as_ref())?;
        Ok(Self::parse_data(header.element_id, data))
    }
}

impl Emitable for Ieee80211FtSubelement {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if !self.valid_for_id() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("Invalid identifier in FTE subelement {}", self.id()),
            ));
        }
        let length = u8::try_from(self.data_len()).map_err(|_| {
            EncodeError::too_large(format!(
                "FTE subelement {} does not fit in its Length field: {} \
                 octets of data",
                self.id(),
                self.data_len()
            ))
        })?;
        append_u8(out, self.id());
        append_u8(out, length);
        match self {
            Self::R1khId(v) => append_bytes(out, v),
            Self::Gtk(v) => v.emit_nested(out)?,
            Self::R0khId(v) | Self::Other(_, v) => append_bytes(out, v),
            Self::Igtk(v) | Self::Bigtk(v) => v.emit_nested(out)?,
            Self::Oci(v) => v.emit_nested(out)?,
        }
        Ok(())
    }
}

/// Data of the GTK subelement of the FTE (IEEE 802.11-2024 `Figure 9-439`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211FtGtkSubelement {
    /// Key ID subfield of the Key Info field, 0 to 3.
    pub key_id: u8,
    /// Key Length field: octets of the GTK, not including the padding.
    pub key_length: u8,
    /// RSC field: the receive sequence counter of the GTK, least significant
    /// octet first.
    pub rsc: [u8; 8],
    /// Wrapped Key field: the padded GTK wrapped with the KEK.
    pub wrapped_key: Vec<u8>,
}

impl Ieee80211FtGtkSubelement {
    pub fn new(
        key_id: u8,
        key_length: u8,
        rsc: [u8; 8],
        wrapped_key: Vec<u8>,
    ) -> Self {
        Self {
            key_id,
            key_length,
            rsc,
            wrapped_key,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211FtGtkSubelement {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&[key_id, reserved, key_length, rsc @ ..], wrapped_key) = buf
            .split_first_chunk::<FT_GTK_HEADER_LEN>()
            .ok_or_else(|| {
                DecodeError::buffer_too_small(buf.len(), FT_GTK_HEADER_LEN)
            })?;
        if key_id & !KEY_ID_MASK != 0 || reserved != 0 {
            return Err("Reserved bits set in FTE GTK Key Info".into());
        }
        check_wrapped_key(key_length, wrapped_key.len())?;
        Ok(Self::new(key_id, key_length, rsc, wrapped_key.to_vec()))
    }
}

impl Emitable for Ieee80211FtGtkSubelement {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        check_wrapped_key(self.key_length, self.wrapped_key.len()).map_err(
            |msg| EncodeError::new(EncodeErrorKind::InvalidValue, msg),
        )?;
        append_u16_le(out, check_key_id(self.key_id)?.into());
        append_u8(out, self.key_length);
        append_bytes(out, &self.rsc);
        append_bytes(out, &self.wrapped_key);
        Ok(())
    }
}

/// Data of the IGTK subelement or of the BIGTK subelement of the FTE (IEEE
/// 802.11-2024 `Figure 9-441` and `Figure 9-443`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211FtMgmtKeySubelement {
    /// Key ID: 4 or 5 for an IGTK, 6 or 7 for a BIGTK.
    pub key_id: u16,
    /// The IPN of an IGTK or the BIPN of a BIGTK: the receive sequence
    /// counter of the key, least significant octet first.
    pub ipn: [u8; 6],
    /// Key Length field: octets of the key, not including the padding.
    pub key_length: u8,
    /// Wrapped Key field: the padded key wrapped with the KEK.
    pub wrapped_key: Vec<u8>,
}

impl Ieee80211FtMgmtKeySubelement {
    pub fn new(
        key_id: u16,
        ipn: [u8; 6],
        key_length: u8,
        wrapped_key: Vec<u8>,
    ) -> Self {
        Self {
            key_id,
            ipn,
            key_length,
            wrapped_key,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211FtMgmtKeySubelement {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&[key_id0, key_id1, ipn @ .., key_length], wrapped_key) = buf
            .split_first_chunk::<FT_MGMT_KEY_HEADER_LEN>()
            .ok_or_else(|| {
                DecodeError::buffer_too_small(buf.len(), FT_MGMT_KEY_HEADER_LEN)
            })?;
        let key_id = u16::from_le_bytes([key_id0, key_id1]);
        if !(4..=7).contains(&key_id) {
            return Err(
                format!("Invalid FTE management key ID {key_id}").into()
            );
        }
        check_wrapped_key(key_length, wrapped_key.len())?;
        Ok(Self::new(key_id, ipn, key_length, wrapped_key.to_vec()))
    }
}

impl Emitable for Ieee80211FtMgmtKeySubelement {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if !(4..=7).contains(&self.key_id) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("Invalid FTE management key ID {}", self.key_id),
            ));
        }
        check_wrapped_key(self.key_length, self.wrapped_key.len()).map_err(
            |msg| EncodeError::new(EncodeErrorKind::InvalidValue, msg),
        )?;
        append_u16_le(out, self.key_id);
        append_bytes(out, &self.ipn);
        append_u8(out, self.key_length);
        append_bytes(out, &self.wrapped_key);
        Ok(())
    }
}
