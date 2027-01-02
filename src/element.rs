// SPDX-License-Identifier: MIT

use std::mem::{offset_of, size_of};

use netlink_packet_core::{
    append_bytes, append_u32_be, append_u8, parse_u8, DecodeError, EmitWriter,
    Emitable, EncodeError, EncodeErrorKind, ErrorContext, Parseable,
    ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    bytes::{append_u16_le, parse_u16_le},
    ft::FtAkm,
    Ieee80211ElementEhtCap, Ieee80211ElementFastBssTransition,
    Ieee80211ElementHeCap, Ieee80211ElementHtCap,
    Ieee80211ElementMeasurementReport, Ieee80211ElementMeasurementRequest,
    Ieee80211ElementMobilityDomain, Ieee80211ElementNeighborReport,
    Ieee80211ElementVhtCap, Ieee80211ExtendedCapability, Ieee80211HePhyCapInfo,
    Ieee80211OperatingClass, Nl80211Ssid,
};

/// [Ieee80211Elements] Vec
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211Elements(pub Vec<Ieee80211Element>);

/// The sender of an information element, for layouts that differ between
/// an AP and a non-AP STA.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211SenderRole {
    Ap,
    NonApSta,
}

/// Information supplied by the caller or preceding elements in the list.
#[derive(Default)]
pub(crate) struct ElementContext {
    ft_akm: FtAkm,
    pub(crate) group_cipher: Option<Ieee80211CipherSuite>,
    he_phy_caps: Option<Ieee80211HePhyCapInfo>,
    sender: Option<Ieee80211SenderRole>,
}

impl ElementContext {
    pub(crate) fn with_akm(akm: Ieee80211AkmSuite) -> Self {
        Self {
            ft_akm: FtAkm::Negotiated(akm),
            ..Self::default()
        }
    }

    fn with_sender(sender: Ieee80211SenderRole) -> Self {
        Self {
            sender: Some(sender),
            ..Self::default()
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211Elements {
    /// Parse a sequence of information elements.
    ///
    /// An element that is not complete - trailing octets too short for
    /// their Length field - ends the parse.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        parse_elements(buf.as_ref(), false, ElementContext::default()).map(Self)
    }
}

impl<T: AsRef<[u8]> + ?Sized> ParseableParametrized<T, Ieee80211AkmSuite>
    for Ieee80211Elements
{
    /// Parse FTEs using the negotiated AKM, regardless of advertised suites.
    fn parse_with_param(
        buf: &T,
        akm: Ieee80211AkmSuite,
    ) -> Result<Self, DecodeError> {
        parse_elements(buf.as_ref(), false, ElementContext::with_akm(akm))
            .map(Self)
    }
}

impl<T: AsRef<[u8]> + ?Sized> ParseableParametrized<T, Ieee80211SenderRole>
    for Ieee80211Elements
{
    /// Use the sender's role and the preceding HE Capabilities element to
    /// determine the EHT-MCS map length.
    fn parse_with_param(
        buf: &T,
        sender: Ieee80211SenderRole,
    ) -> Result<Self, DecodeError> {
        parse_elements(buf.as_ref(), false, ElementContext::with_sender(sender))
            .map(Self)
    }
}

/// Parse `buf`, which holds complete elements only: unlike
/// [`Ieee80211Elements::parse`], fail on trailing octets too short for
/// their Length field.
pub(crate) fn parse_complete_elements(
    buf: &[u8],
) -> Result<Vec<Ieee80211Element>, DecodeError> {
    parse_elements(buf, true, ElementContext::default())
}

pub(crate) fn parse_complete_elements_from(
    buf: &[u8],
    sender: Ieee80211SenderRole,
) -> Result<Vec<Ieee80211Element>, DecodeError> {
    parse_elements(buf, true, ElementContext::with_sender(sender))
}

/// Parse the elements of `buf`. Trailing octets too short for their Length
/// field end the parse, or fail it when `complete` is set.
fn parse_elements(
    buf: &[u8],
    complete: bool,
    mut context: ElementContext,
) -> Result<Vec<Ieee80211Element>, DecodeError> {
    let mut rest = buf;
    let mut ret = Vec::new();
    while !rest.is_empty() {
        let (header, body) = match Ieee80211ElementBuffer::split(rest) {
            Ok(split) => split,
            Err(_) if !complete => break,
            Err(e) => return Err(e),
        };
        ret.push(Ieee80211Element::parse_body(header, body, &mut context)?);
        rest = &rest[header.buffer_len()..];
    }
    Ok(ret)
}

impl Emitable for Ieee80211Elements {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for element in &self.0 {
            element.emit_nested(out)?;
        }
        Ok(())
    }
}

impl From<&Vec<Ieee80211Element>> for Ieee80211Elements {
    fn from(d: &Vec<Ieee80211Element>) -> Self {
        Self(d.to_vec())
    }
}

impl From<Ieee80211Elements> for Vec<Ieee80211Element> {
    fn from(v: Ieee80211Elements) -> Vec<Ieee80211Element> {
        v.0
    }
}

// These are `Element IDs` defined in IEEE 802.11-2020
const ELEMENT_ID_SSID: u8 = 0;
const ELEMENT_ID_SUPPORTED_RATES: u8 = 1;
const ELEMENT_ID_CHANNEL: u8 = 3;
/// Element ID of the IBSS Parameter Set element (IEEE 802.11-2024 9.4.2.6).
const ELEMENT_ID_IBSS_PARAMETER_SET: u8 = 6;
/// Element ID of the Extended Supported Rates and BSS Membership Selectors
/// element (IEEE 802.11-2024 9.4.2.11).
const ELEMENT_ID_EXTENDED_SUPPORTED_RATES: u8 = 50;
const ELEMENT_ID_COUNTRY: u8 = 7;
/// Element ID of the Power Capability element (IEEE 802.11-2024 9.4.2.13).
const ELEMENT_ID_POWER_CAPABILITY: u8 = 33;
/// Element ID of the ERP element (IEEE 802.11-2024 9.4.2.10).
const ELEMENT_ID_ERP: u8 = 42;
const ELEMENT_ID_HT_CAP: u8 = 45;
/// Element ID of the RM Enabled Capabilities element (IEEE 802.11-2024
/// 9.4.2.43).
const ELEMENT_ID_RM_ENABLED_CAPABILITIES: u8 = 70;
/// Element ID of the 20/40 BSS Intolerant Channel Report element (IEEE
/// 802.11-2024 9.4.2.56).
const ELEMENT_ID_BSS_INTOLERANT_CHANNEL_REPORT: u8 = 73;
/// Element ID of the Extended Capabilities element (IEEE 802.11-2020
/// 9.4.2.26).
const ELEMENT_ID_EXTENDED_CAPABILITY: u8 = 127;
/// Element ID of the RSNE (IEEE 802.11-2020 9.4.2.25).
pub(crate) const ELEMENT_ID_RSN: u8 = 48;
/// Element ID of the Measurement Request element (IEEE 802.11-2024
/// 9.4.2.19).
const ELEMENT_ID_MEASUREMENT_REQUEST: u8 = 38;
/// Element ID of the Measurement Report element (IEEE 802.11-2024
/// 9.4.2.20).
const ELEMENT_ID_MEASUREMENT_REPORT: u8 = 39;
/// Element ID of the Neighbor Report element (IEEE 802.11-2024 9.4.2.35).
const ELEMENT_ID_NEIGHBOR_REPORT: u8 = 52;
/// Element ID of the Supported Operating Classes element (IEEE 802.11-2024
/// 9.4.2.52).
const ELEMENT_ID_SUPPORTED_OPERATING_CLASSES: u8 = 59;
/// Element ID of the BSS Max Idle Period element (IEEE 802.11-2024
/// 9.4.2.77).
const ELEMENT_ID_BSS_MAX_IDLE_PERIOD: u8 = 90;
/// Element ID of the Mobility Domain element (IEEE 802.11-2024
/// 9.4.2.45).
pub(crate) const ELEMENT_ID_MDIE: u8 = 54;
/// Element ID of the Fast BSS Transition element (IEEE 802.11-2024
/// 9.4.2.46).
const ELEMENT_ID_FTIE: u8 = 55;
/// Element ID of the RSNXE (IEEE 802.11-2020 9.4.2.25a).
const ELEMENT_ID_RSN_EXT: u8 = 244;
const ELEMENT_ID_VHT_CAP: u8 = 191;
/// Element ID of a vendor specific element (IEEE 802.11-2024
/// `Table 9-77`).
pub(crate) const ELEMENT_ID_VENDOR: u8 = 221;
/// Element ID of an extensible element: its body starts with the Element ID
/// Extension field (IEEE 802.11-2024 9.4.2, `Figure 9-208`).
pub(crate) const ELEMENT_ID_EXTENSION: u8 = 255;
const ELEMENT_ID_EXTENSION_HE_CAP: u8 = 35;
const ELEMENT_ID_EXTENSION_EHT_CAP: u8 = 108;

/// The two-octet header of every information element, IEEE 802.11-2024
/// `Figure 9-208`:
///
/// ```text
/// Element ID (1) | Length (1) | Element ID Extension (0 or 1) | Information
/// ```
///
/// The Element ID Extension field is part of the element body and is present
/// only when the Element ID is 255 (an extensible element), in which case it
/// is the first body octet; `Length` counts every body octet, including the
/// Element ID Extension field.
///
/// The body is not part of this struct: it is variable length, so parsing an
/// element means keeping it next to the header, as done by [`Self::split`].
#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct Ieee80211ElementBuffer {
    /// Element ID, 255 for an extensible element.
    pub(crate) element_id: u8,
    /// Number of octets following this header: the Element ID Extension
    /// field when present, plus the Information field.
    pub(crate) length: u8,
}

impl Ieee80211ElementBuffer {
    /// Number of octets of this header.
    pub(crate) const LEN: usize = size_of::<Self>();

    /// The header of an element whose body is `length` octets long.
    pub(crate) fn new(element_id: u8, length: u8) -> Self {
        Self { element_id, length }
    }

    /// Split `buf` (the start of an element, `Element ID || Length || body`)
    /// into the element header and the element body.
    ///
    /// `buf` may hold several concatenated elements: only the element at its
    /// start is decoded, and the returned body is cut down to the `Length`
    /// octets, so nothing that follows the element is mistaken for its
    /// Information field. An error is returned when `buf` does not hold the
    /// complete body the Length field promises.
    pub(crate) fn split(buf: &[u8]) -> Result<(&Self, &[u8]), DecodeError> {
        let (header, body) = Self::ref_from_prefix(buf)
            .map_err(|_| DecodeError::buffer_too_small(buf.len(), Self::LEN))?;
        let length = header.length as usize;
        if body.len() < length {
            return Err(DecodeError::from(format!(
                "Truncated element: the Length field says {length} octets, \
                 but only {} follow the {}-octet header",
                body.len(),
                Self::LEN
            )));
        }
        Ok((header, &body[..length]))
    }

    /// Total number of octets of the element: this header plus its body.
    pub(crate) fn buffer_len(&self) -> usize {
        Self::LEN + self.length as usize
    }

    /// Whether the element carries an Element ID Extension field, i.e.
    /// whether [`Self::element_id`] is 255.
    pub(crate) fn has_element_id_ext(&self) -> bool {
        self.element_id == ELEMENT_ID_EXTENSION
    }

    /// The Element ID Extension field of an extensible element: the first
    /// octet of its body. `None` when the element is not extensible or the
    /// body is empty.
    pub(crate) fn element_id_ext(&self, body: &[u8]) -> Option<u8> {
        if self.has_element_id_ext() {
            body.first().copied()
        } else {
            None
        }
    }
}

/// IEEE 802.11-2024 `9.4.2 Elements`
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211Element {
    /// SSID octets.
    Ssid(Nl80211Ssid),
    /// Supported rates in units of 500 kb/s, if necessary rounded up to the
    /// next 500 kb/
    SupportedRatesAndSelectors(Vec<Ieee80211RateAndSelector>),
    /// Extended supported rates in units of 500 kb/s, if necessary rounded
    /// up to the next 500 kb/s, plus BSS membership selectors not carried in
    /// the Supported Rates and BSS Membership Selectors element.
    ExtendedSupportedRatesAndSelectors(Vec<Ieee80211RateAndSelector>),
    /// Allow channel number identification for STAs.
    Channel(u8),
    /// IBSS Parameter Set element (IEEE 802.11-2024 9.4.2.6).
    IbssParameterSet(Ieee80211ElementIbssParameterSet),
    /// Power Capability element (IEEE 802.11-2024 9.4.2.13).
    PowerCapability(Ieee80211ElementPowerCapability),
    /// ERP element (IEEE 802.11-2024 9.4.2.10).
    Erp(Ieee80211ElementErp),
    Country(Ieee80211ElementCountry),
    HtCapability(Ieee80211ElementHtCap),
    /// RM Enabled Capabilities element (IEEE 802.11-2024 9.4.2.43).
    RmEnabledCapabilities(Ieee80211ElementRmEnabledCapabilities),
    /// 20/40 BSS Intolerant Channel Report element (IEEE 802.11-2024
    /// 9.4.2.56).
    BssIntolerantChannelReport(Ieee80211ElementBssIntolerantChannelReport),
    Rsn(Ieee80211ElementRsn),
    MeasurementRequest(Ieee80211ElementMeasurementRequest),
    MeasurementReport(Ieee80211ElementMeasurementReport),
    NeighborReport(Ieee80211ElementNeighborReport),
    /// Supported Operating Classes (IEEE 802.11-2024 9.4.2.52).
    SupportedOperatingClasses(Ieee80211ElementSupportedOperatingClasses),
    /// BSS Max Idle Period (IEEE 802.11-2024 9.4.2.77).
    BssMaxIdlePeriod(Ieee80211ElementBssMaxIdlePeriod),
    MobilityDomain(Ieee80211ElementMobilityDomain),
    FastBssTransition(Ieee80211ElementFastBssTransition),
    /// Extended RSN Capabilities (RSNXE), e.g. the SAE Hash-to-Element
    /// indicator.
    RsnExt(Ieee80211ElementRsnExt),
    VhtCapability(Ieee80211ElementVhtCap),
    /// Vendor specific data.
    Vendor(Vec<u8>),
    HeCapability(Ieee80211ElementHeCap),
    /// EHT Capabilities element (IEEE 802.11be-2024 9.4.2.323).
    EhtCapability(Ieee80211ElementEhtCap),
    /// Extended Capabilities (IEEE 802.11-2020 9.4.2.26).
    ExtendedCapability(Ieee80211ExtendedCapability),
    Other(u8, Vec<u8>),
}

impl Ieee80211Element {
    /// The Element ID field of IEEE 802.11-2024 `Figure 9-208`.
    pub(crate) fn id(&self) -> u8 {
        match self {
            Self::Ssid(_) => ELEMENT_ID_SSID,
            Self::SupportedRatesAndSelectors(_) => ELEMENT_ID_SUPPORTED_RATES,
            Self::ExtendedSupportedRatesAndSelectors(_) => {
                ELEMENT_ID_EXTENDED_SUPPORTED_RATES
            }
            Self::Channel(_) => ELEMENT_ID_CHANNEL,
            Self::IbssParameterSet(_) => ELEMENT_ID_IBSS_PARAMETER_SET,
            Self::PowerCapability(_) => ELEMENT_ID_POWER_CAPABILITY,
            Self::Erp(_) => ELEMENT_ID_ERP,
            Self::Country(_) => ELEMENT_ID_COUNTRY,
            Self::Rsn(_) => ELEMENT_ID_RSN,
            Self::NeighborReport(_) => ELEMENT_ID_NEIGHBOR_REPORT,
            Self::SupportedOperatingClasses(_) => {
                ELEMENT_ID_SUPPORTED_OPERATING_CLASSES
            }
            Self::BssMaxIdlePeriod(_) => ELEMENT_ID_BSS_MAX_IDLE_PERIOD,
            Self::MobilityDomain(_) => ELEMENT_ID_MDIE,
            Self::FastBssTransition(_) => ELEMENT_ID_FTIE,
            Self::RsnExt(_) => ELEMENT_ID_RSN_EXT,
            Self::Vendor(_) => ELEMENT_ID_VENDOR,
            Self::HtCapability(_) => ELEMENT_ID_HT_CAP,
            Self::RmEnabledCapabilities(_) => {
                ELEMENT_ID_RM_ENABLED_CAPABILITIES
            }
            Self::BssIntolerantChannelReport(_) => {
                ELEMENT_ID_BSS_INTOLERANT_CHANNEL_REPORT
            }
            Self::MeasurementRequest(_) => ELEMENT_ID_MEASUREMENT_REQUEST,
            Self::MeasurementReport(_) => ELEMENT_ID_MEASUREMENT_REPORT,
            Self::VhtCapability(_) => ELEMENT_ID_VHT_CAP,
            Self::HeCapability(_) | Self::EhtCapability(_) => {
                ELEMENT_ID_EXTENSION
            }
            Self::ExtendedCapability(_) => ELEMENT_ID_EXTENDED_CAPABILITY,
            Self::Other(id, _) => *id,
        }
    }

    /// Parse the body of an element whose header was decoded by
    /// [`Ieee80211ElementBuffer::split`].
    ///
    /// `body` holds the `Length` octets that follow the header, including
    /// the Element ID Extension field for extensible elements.
    pub(crate) fn parse_body(
        header: &Ieee80211ElementBuffer,
        body: &[u8],
        context: &mut ElementContext,
    ) -> Result<Self, DecodeError> {
        Ok(match header.element_id {
            ELEMENT_ID_SSID => match Nl80211Ssid::new(body) {
                Ok(ssid) => Self::Ssid(ssid),
                Err(_) => Self::Other(ELEMENT_ID_SSID, body.to_vec()),
            },
            ELEMENT_ID_SUPPORTED_RATES => Self::SupportedRatesAndSelectors(
                body.iter()
                    .map(|d| Ieee80211RateAndSelector::from(*d))
                    .collect(),
            ),
            ELEMENT_ID_EXTENDED_SUPPORTED_RATES => {
                Self::ExtendedSupportedRatesAndSelectors(
                    body.iter()
                        .map(|d| Ieee80211RateAndSelector::from(*d))
                        .collect(),
                )
            }
            ELEMENT_ID_CHANNEL => Self::Channel(
                parse_u8(body).context("Invalid DSSS(channel) element")?,
            ),
            ELEMENT_ID_IBSS_PARAMETER_SET => Self::IbssParameterSet(
                Ieee80211ElementIbssParameterSet::parse(body)?,
            ),
            ELEMENT_ID_POWER_CAPABILITY => Self::PowerCapability(
                Ieee80211ElementPowerCapability::parse(body)?,
            ),
            ELEMENT_ID_ERP => Self::Erp(Ieee80211ElementErp::parse(body)?),
            ELEMENT_ID_COUNTRY => {
                Self::Country(Ieee80211ElementCountry::parse(body)?)
            }
            ELEMENT_ID_RM_ENABLED_CAPABILITIES => Self::RmEnabledCapabilities(
                Ieee80211ElementRmEnabledCapabilities::parse(body)?,
            ),
            ELEMENT_ID_BSS_INTOLERANT_CHANNEL_REPORT => {
                Self::BssIntolerantChannelReport(
                    Ieee80211ElementBssIntolerantChannelReport::parse(body)?,
                )
            }
            ELEMENT_ID_RSN => {
                let rsn = Ieee80211ElementRsn::parse(body)?;
                context.ft_akm.update(&rsn.akm_suites);
                context.group_cipher = rsn.group_cipher;
                Self::Rsn(rsn)
            }
            ELEMENT_ID_MEASUREMENT_REQUEST => Self::MeasurementRequest(
                Ieee80211ElementMeasurementRequest::parse(body)?,
            ),
            ELEMENT_ID_MEASUREMENT_REPORT => Self::MeasurementReport(
                Ieee80211ElementMeasurementReport::parse(body)?,
            ),
            ELEMENT_ID_NEIGHBOR_REPORT => Self::NeighborReport(
                Ieee80211ElementNeighborReport::parse(body)?,
            ),
            ELEMENT_ID_SUPPORTED_OPERATING_CLASSES => {
                Self::SupportedOperatingClasses(
                    Ieee80211ElementSupportedOperatingClasses::parse(body)?,
                )
            }
            ELEMENT_ID_BSS_MAX_IDLE_PERIOD => Self::BssMaxIdlePeriod(
                Ieee80211ElementBssMaxIdlePeriod::parse(body)?,
            ),
            ELEMENT_ID_MDIE => Self::MobilityDomain(
                Ieee80211ElementMobilityDomain::parse(body)?,
            ),
            ELEMENT_ID_FTIE => Self::FastBssTransition(match context.ft_akm {
                FtAkm::Negotiated(akm) | FtAkm::Inferred(akm) => {
                    Ieee80211ElementFastBssTransition::parse_with_param(
                        body, akm,
                    )?
                }
                FtAkm::Unspecified => {
                    Ieee80211ElementFastBssTransition::parse(body)?
                }
                FtAkm::Ambiguous => {
                    return Ok(Self::Other(ELEMENT_ID_FTIE, body.to_vec()))
                }
            }),
            ELEMENT_ID_RSN_EXT => {
                Self::RsnExt(Ieee80211ElementRsnExt::parse(body)?)
            }
            ELEMENT_ID_VENDOR => Self::Vendor(body.to_vec()),
            ELEMENT_ID_HT_CAP => {
                Self::HtCapability(Ieee80211ElementHtCap::parse(body)?)
            }
            ELEMENT_ID_VHT_CAP => {
                Self::VhtCapability(Ieee80211ElementVhtCap::parse(body)?)
            }
            ELEMENT_ID_EXTENDED_CAPABILITY => Self::ExtendedCapability(
                Ieee80211ExtendedCapability::parse(body)?,
            ),
            ELEMENT_ID_EXTENSION => match header.element_id_ext(body) {
                Some(ELEMENT_ID_EXTENSION_HE_CAP) => {
                    let he = Ieee80211ElementHeCap::parse(&body[1..])?;
                    context.he_phy_caps = Some(he.phy_caps);
                    Self::HeCapability(he)
                }
                Some(ELEMENT_ID_EXTENSION_EHT_CAP) => {
                    match Ieee80211ElementEhtCap::parse_with_context(
                        &body[1..],
                        context.he_phy_caps.as_ref(),
                        context.sender,
                    )? {
                        Some(cap) => Self::EhtCapability(cap),
                        None => {
                            Self::Other(ELEMENT_ID_EXTENSION, body.to_vec())
                        }
                    }
                }
                _ => Self::Other(ELEMENT_ID_EXTENSION, body.to_vec()),
            },
            element_id => Self::Other(element_id, body.to_vec()),
        })
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211Element {
    /// Parse one complete information element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (header, body) = Ieee80211ElementBuffer::split(buf.as_ref())?;
        Self::parse_body(header, body, &mut ElementContext::default())
    }
}

impl Emitable for Ieee80211Element {
    /// Fails when the body is longer than the 255 octets the Length field
    /// holds. Such a body is not split into Fragment elements (IEEE
    /// 802.11-2024 10.28.11): no typed element is fragmentable, and a
    /// fragmented element is parsed as its leading element followed by
    /// [`Self::Other`] Fragment elements, which emit back unchanged.
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let start = out.len();
        // The Length field is set once the body is emitted.
        let header = Ieee80211ElementBuffer::new(self.id(), 0);
        append_bytes(out, header.as_bytes());
        match self {
            Self::Ssid(s) => {
                append_bytes(out, s.as_bytes());
            }
            Self::SupportedRatesAndSelectors(v)
            | Self::ExtendedSupportedRatesAndSelectors(v) => {
                for rate in v {
                    append_u8(out, u8::from(*rate));
                }
            }
            Self::Channel(v) => append_u8(out, *v),
            Self::IbssParameterSet(v) => v.emit_nested(out)?,
            Self::PowerCapability(v) => v.emit_nested(out)?,
            Self::Erp(v) => v.emit_nested(out)?,
            Self::Country(v) => v.emit_nested(out)?,
            Self::Rsn(v) => v.emit_nested(out)?,
            Self::MeasurementRequest(v) => v.emit_nested(out)?,
            Self::MeasurementReport(v) => v.emit_nested(out)?,
            Self::NeighborReport(v) => v.emit_nested(out)?,
            Self::SupportedOperatingClasses(v) => v.emit_nested(out)?,
            Self::BssMaxIdlePeriod(v) => v.emit_nested(out)?,
            Self::MobilityDomain(v) => v.emit_nested(out)?,
            Self::FastBssTransition(v) => v.emit_nested(out)?,
            Self::RsnExt(v) => v.emit_nested(out)?,
            Self::Vendor(v) => append_bytes(out, v.as_slice()),
            Self::HtCapability(v) => v.emit_nested(out)?,
            Self::RmEnabledCapabilities(v) => v.emit_nested(out)?,
            Self::BssIntolerantChannelReport(v) => v.emit_nested(out)?,
            Self::VhtCapability(v) => v.emit_nested(out)?,
            Self::HeCapability(v) => {
                append_u8(out, ELEMENT_ID_EXTENSION_HE_CAP);
                v.emit_nested(out)?
            }
            Self::EhtCapability(v) => {
                append_u8(out, ELEMENT_ID_EXTENSION_EHT_CAP);
                v.emit_nested(out)?
            }
            Self::ExtendedCapability(v) => v.emit_nested(out)?,
            Self::Other(_, data) => append_bytes(out, data.as_slice()),
        }
        let length = out.len() - start - Ieee80211ElementBuffer::LEN;
        let length = u8::try_from(length).map_err(|_| {
            EncodeError::too_large(format!(
                "Element {} does not fit in its Length field: {length} octets \
                 of body",
                self.id()
            ))
        })?;
        out.patch(
            start + offset_of!(Ieee80211ElementBuffer, length),
            &[length],
        )
    }
}

/// OneHundredAndThirty Delimiter that starts the Current Operating Class
/// Extension Sequence (IEEE 802.11-2024 9.4.2.52).
const OPERATING_CLASS_EXTENSION_DELIMITER: u8 = 130;
/// Zero Delimiter that starts the Operating Class Duple Sequence (IEEE
/// 802.11-2024 9.4.2.52).
const OPERATING_CLASS_DUPLE_DELIMITER: u8 = 0;

/// Supported Operating Classes element (IEEE 802.11-2024 9.4.2.52).
///
/// The Current Operating Class field, the Operating Classes field and the
/// optional Current Operating Class Extension Sequence and Operating Class
/// Duple Sequence are kept separately. An `Option` that is `Some` preserves
/// the delimiter of the optional sequence even when its value list is empty.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ElementSupportedOperatingClasses {
    /// Current Operating Class field: the operating class in use for
    /// transmission and reception. Its full value is this class followed by
    /// [`Self::current_operating_class_extension`] when that field is set.
    pub current_operating_class: Ieee80211OperatingClass,
    /// Operating Classes field: the 1-octet operating classes in descending
    /// order of preference.
    pub operating_classes: Vec<Ieee80211OperatingClass>,
    /// Current Operating Class Extension field: the Operating Class octets
    /// after the OneHundredAndThirty Delimiter, with the 80+ behavior limit
    /// octets followed by the one without it. `None` when the sequence is
    /// absent.
    pub current_operating_class_extension: Option<Vec<Ieee80211OperatingClass>>,
    /// Operating Class Duple List: the 2-octet operating classes after the
    /// Zero Delimiter. Each pair is an Operating Class octet with the 80+
    /// behavior limit followed by one without it. `None` when the sequence
    /// is absent.
    pub operating_class_duples: Option<Vec<[Ieee80211OperatingClass; 2]>>,
}

impl Ieee80211ElementSupportedOperatingClasses {
    /// A Supported Operating Classes element without the optional extension
    /// and duple sequences.
    pub fn new(
        current_operating_class: Ieee80211OperatingClass,
        operating_classes: Vec<Ieee80211OperatingClass>,
    ) -> Self {
        Self {
            current_operating_class,
            operating_classes,
            current_operating_class_extension: None,
            operating_class_duples: None,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ElementSupportedOperatingClasses
{
    /// Parse the body of a Supported Operating Classes element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&current, mut rest) = buf.split_first().ok_or_else(|| {
            DecodeError::from(format!(
                "Invalid Supported Operating Classes element, expecting at \
                 least 1 octet, got {buf:?}"
            ))
        })?;
        let mut operating_classes = Vec::new();
        let mut current_operating_class_extension = None;
        let mut operating_class_duples = None;
        while let Some((&class, tail)) = rest.split_first() {
            rest = tail;
            match class {
                OPERATING_CLASS_EXTENSION_DELIMITER => {
                    let mut extension = Vec::new();
                    while let Some((&class, tail)) = rest.split_first() {
                        rest = tail;
                        if class == OPERATING_CLASS_DUPLE_DELIMITER {
                            operating_class_duples =
                                Some(parse_operating_class_duples(rest)?);
                            break;
                        }
                        extension.push(class.into());
                    }
                    current_operating_class_extension = Some(extension);
                    break;
                }
                OPERATING_CLASS_DUPLE_DELIMITER => {
                    operating_class_duples =
                        Some(parse_operating_class_duples(rest)?);
                    break;
                }
                _ => operating_classes.push(class.into()),
            }
        }
        Ok(Self {
            current_operating_class: current.into(),
            operating_classes,
            current_operating_class_extension,
            operating_class_duples,
        })
    }
}

fn parse_operating_class_duples(
    buf: &[u8],
) -> Result<Vec<[Ieee80211OperatingClass; 2]>, DecodeError> {
    if buf.len() % 2 != 0 {
        return Err(format!(
            "Invalid Operating Class Duple List length, expecting an even \
             number of octets, got {buf:?}"
        )
        .into());
    }
    Ok(buf
        .chunks_exact(2)
        .map(|pair| [pair[0].into(), pair[1].into()])
        .collect())
}

impl Emitable for Ieee80211ElementSupportedOperatingClasses {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let is_delimiter = |class: &Ieee80211OperatingClass| {
            let class = u8::from(*class);
            class == OPERATING_CLASS_EXTENSION_DELIMITER
                || class == OPERATING_CLASS_DUPLE_DELIMITER
        };
        if self.operating_classes.iter().any(is_delimiter) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "Operating Classes field contains a delimiter octet: \
                     {self:?}"
                ),
            ));
        }
        if self.current_operating_class_extension.as_ref().is_some_and(
            |extension| {
                extension.iter().any(|class| {
                    u8::from(*class) == OPERATING_CLASS_DUPLE_DELIMITER
                })
            },
        ) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "Current Operating Class Extension field contains the \
                     Zero Delimiter octet: {self:?}"
                ),
            ));
        }
        append_u8(out, self.current_operating_class.into());
        for class in &self.operating_classes {
            append_u8(out, (*class).into());
        }
        if let Some(extension) = &self.current_operating_class_extension {
            append_u8(out, OPERATING_CLASS_EXTENSION_DELIMITER);
            for class in extension {
                append_u8(out, (*class).into());
            }
        }
        if let Some(duples) = &self.operating_class_duples {
            append_u8(out, OPERATING_CLASS_DUPLE_DELIMITER);
            for duple in duples {
                append_u8(out, duple[0].into());
                append_u8(out, duple[1].into());
            }
        }
        Ok(())
    }
}

/// Octets of the body of the BSS Max Idle Period element: the Max Idle
/// Period and Idle Options fields.
const BSS_MAX_IDLE_PERIOD_LEN: usize = 3;

bitflags::bitflags! {
    /// Idle Options field of the BSS Max Idle Period element (IEEE
    /// 802.11-2024 `Figure 9-542`).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211IdleOptions: u8 {
        /// The Protected Keep-Alive Required subfield: only a protected
        /// frame indicates activity.
        const ProtectedKeepAliveRequired = 1 << 0;
        const _ = !0;
    }
}

/// BSS Max Idle Period element (IEEE 802.11-2024 9.4.2.77): the time a
/// non-AP STA can refrain from transmitting frames to the AP before the AP
/// disassociates it due to inactivity.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211ElementBssMaxIdlePeriod {
    /// Max Idle Period field: the BSS max idle period in units of 1000 TUs
    /// for a non-S1G STA, or the S1G Listen Interval encoded value.
    pub max_idle_period: u16,
    /// Idle Options field.
    pub idle_options: Ieee80211IdleOptions,
}

impl Ieee80211ElementBssMaxIdlePeriod {
    pub fn new(
        max_idle_period: u16,
        idle_options: Ieee80211IdleOptions,
    ) -> Self {
        Self {
            max_idle_period,
            idle_options,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ElementBssMaxIdlePeriod
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let [period0, period1, idle_options] =
            <[u8; BSS_MAX_IDLE_PERIOD_LEN]>::try_from(buf).map_err(|_| {
                DecodeError::from(format!(
                    "Invalid BSS Max Idle Period element, expecting \
                     {BSS_MAX_IDLE_PERIOD_LEN} octets, got {buf:?}"
                ))
            })?;
        Ok(Self::new(
            u16::from_le_bytes([period0, period1]),
            Ieee80211IdleOptions::from_bits_retain(idle_options),
        ))
    }
}

impl Emitable for Ieee80211ElementBssMaxIdlePeriod {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16_le(out, self.max_idle_period);
        append_u8(out, self.idle_options.bits());
        Ok(())
    }
}

const BSS_MEMBERSHIP_SELECTOR_SAE_HASH: u8 = 123;
const BSS_MEMBERSHIP_SELECTOR_EPD: u8 = 124;
const BSS_MEMBERSHIP_SELECTOR_GLK: u8 = 125;
const BSS_MEMBERSHIP_SELECTOR_VHT_PHY: u8 = 126;
const BSS_MEMBERSHIP_SELECTOR_HT_PHY: u8 = 127;
const BSS_MEMBERSHIP_SELECTOR_HE_PHY: u8 = 122;
const BSS_MEMBERSHIP_SELECTOR_EHT_PHY: u8 = 121;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211RateAndSelector {
    /// BSS basic rate in units of 500 kb/s, if necessary rounded up to the
    /// next 500 kbs.
    BssBasicRateSet(u8),
    /// Rate in units of 500 kb/s, if necessary rounded up to the next 500 kbs.
    Rate(u8),
    SelectorHt,
    SelectorVht,
    /// Indicates that support for the mandatory features of Clause 27 (HE
    /// PHY) is required in order to join the BSS.
    SelectorHe,
    /// Indicates that support for the mandatory features of 11.50 is required
    /// in order to join the BSS that was the source of the Supported Rates and
    /// BSS Membership Selectors element or Extended Supported Rates and BSS
    /// Membership Selectors element containing this value.
    SelectorGlk,
    /// Indicates that support for EPD is required in order to join the BSS
    /// that was the source of the Supported Rates and BSS Membership
    /// Selectors element or Extended Supported Rates and BSS Membership
    /// Selectors element containing this value.
    SelectorEpd,
    /// ndicates that support for the direct hashing to element technique in
    /// SAE is required in order to join the BSS.
    SelectorSaeHash,
    /// Indicates that support for the mandatory features of Clause 36 (EHT
    /// PHY) is required in order to join the BSS (802.11be Table 9-131).
    SelectorEht,
}

impl From<u8> for Ieee80211RateAndSelector {
    fn from(d: u8) -> Self {
        const MSB_MASK: u8 = 0b1000_0000;
        let msb: bool = (d & MSB_MASK) == MSB_MASK;
        let value = d & !MSB_MASK;
        if msb {
            match value {
                BSS_MEMBERSHIP_SELECTOR_SAE_HASH => Self::SelectorSaeHash,
                BSS_MEMBERSHIP_SELECTOR_EPD => Self::SelectorEpd,
                BSS_MEMBERSHIP_SELECTOR_GLK => Self::SelectorGlk,
                BSS_MEMBERSHIP_SELECTOR_VHT_PHY => Self::SelectorVht,
                BSS_MEMBERSHIP_SELECTOR_HT_PHY => Self::SelectorHt,
                BSS_MEMBERSHIP_SELECTOR_HE_PHY => Self::SelectorHe,
                BSS_MEMBERSHIP_SELECTOR_EHT_PHY => Self::SelectorEht,
                _ => Self::BssBasicRateSet(value),
            }
        } else {
            Self::Rate(value)
        }
    }
}

impl From<Ieee80211RateAndSelector> for u8 {
    fn from(v: Ieee80211RateAndSelector) -> u8 {
        const MSB: u8 = 0b1000_0000;
        match v {
            Ieee80211RateAndSelector::BssBasicRateSet(r) => r & !MSB | MSB,
            Ieee80211RateAndSelector::SelectorHt => {
                BSS_MEMBERSHIP_SELECTOR_HT_PHY | MSB
            }
            Ieee80211RateAndSelector::SelectorVht => {
                BSS_MEMBERSHIP_SELECTOR_VHT_PHY | MSB
            }
            Ieee80211RateAndSelector::SelectorHe => {
                BSS_MEMBERSHIP_SELECTOR_HE_PHY | MSB
            }
            Ieee80211RateAndSelector::SelectorEht => {
                BSS_MEMBERSHIP_SELECTOR_EHT_PHY | MSB
            }
            Ieee80211RateAndSelector::SelectorGlk => {
                BSS_MEMBERSHIP_SELECTOR_GLK | MSB
            }
            Ieee80211RateAndSelector::SelectorEpd => {
                BSS_MEMBERSHIP_SELECTOR_EPD | MSB
            }
            Ieee80211RateAndSelector::SelectorSaeHash => {
                BSS_MEMBERSHIP_SELECTOR_SAE_HASH | MSB
            }
            Ieee80211RateAndSelector::Rate(r) => r,
        }
    }
}

/// IBSS Parameter Set element (IEEE 802.11-2024 9.4.2.6).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211ElementIbssParameterSet {
    /// ATIM Window field, in TUs.
    pub atim_window: u16,
}

impl Ieee80211ElementIbssParameterSet {
    pub fn new(atim_window: u16) -> Self {
        Self { atim_window }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ElementIbssParameterSet
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let [atim0, atim1] = <[u8; 2]>::try_from(buf).map_err(|_| {
            DecodeError::from(format!(
                "Invalid IBSS Parameter Set element, expecting 2 octets, got \
                 {buf:?}"
            ))
        })?;
        Ok(Self::new(u16::from_le_bytes([atim0, atim1])))
    }
}

impl Emitable for Ieee80211ElementIbssParameterSet {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16_le(out, self.atim_window);
        Ok(())
    }
}

/// 20/40 BSS Intolerant Channel Report element (IEEE 802.11-2024 9.4.2.56).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ElementBssIntolerantChannelReport {
    /// Operating Class field of the Channel List field.
    pub operating_class: Ieee80211OperatingClass,
    /// Channel List field.
    pub channels: Vec<u8>,
}

impl Ieee80211ElementBssIntolerantChannelReport {
    pub fn new(
        operating_class: Ieee80211OperatingClass,
        channels: Vec<u8>,
    ) -> Self {
        Self {
            operating_class,
            channels,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ElementBssIntolerantChannelReport
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&operating_class, channels) =
            buf.split_first().ok_or_else(|| {
                DecodeError::from(format!(
                    "Invalid 20/40 BSS Intolerant Channel Report element: \
                     missing Operating Class field: {buf:?}"
                ))
            })?;
        Ok(Self::new(operating_class.into(), channels.to_vec()))
    }
}

impl Emitable for Ieee80211ElementBssIntolerantChannelReport {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.operating_class.into());
        append_bytes(out, &self.channels);
        Ok(())
    }
}

/// Power Capability element (IEEE 802.11-2024 9.4.2.13).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211ElementPowerCapability {
    /// Minimum Transmit Power Capability field, in dBm (2s complement).
    pub minimum_transmit_power: i8,
    /// Maximum Transmit Power Capability field, in dBm (2s complement).
    pub maximum_transmit_power: i8,
}

impl Ieee80211ElementPowerCapability {
    pub fn new(minimum_transmit_power: i8, maximum_transmit_power: i8) -> Self {
        Self {
            minimum_transmit_power,
            maximum_transmit_power,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementPowerCapability {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let [minimum_transmit_power, maximum_transmit_power] =
            <[u8; 2]>::try_from(buf).map_err(|_| {
                DecodeError::from(format!(
                    "Invalid Power Capability element, expecting 2 octets, \
                     got {buf:?}"
                ))
            })?;
        Ok(Self::new(
            minimum_transmit_power as i8,
            maximum_transmit_power as i8,
        ))
    }
}

impl Emitable for Ieee80211ElementPowerCapability {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.minimum_transmit_power as u8);
        append_u8(out, self.maximum_transmit_power as u8);
        Ok(())
    }
}

bitflags::bitflags! {
    /// ERP Parameters field of the ERP element (IEEE 802.11-2024 `Figure
    /// 9-232`).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211ErpParameters: u8 {
        /// NonERP_Present (B0): a non-ERP STA is present in the BSS.
        const NonErpPresent = 1 << 0;
        /// Use_Protection (B1): ERP protection is required.
        const UseProtection = 1 << 1;
        /// Barker_Preamble_Mode (B2): 0 selects short preambles, 1 long
        /// preambles.
        const BarkerPreambleMode = 1 << 2;
        const _ = !0;
    }
}

/// ERP element (IEEE 802.11-2024 9.4.2.10).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211ElementErp {
    /// ERP Parameters field.
    pub parameters: Ieee80211ErpParameters,
}

impl Ieee80211ElementErp {
    pub fn new(parameters: Ieee80211ErpParameters) -> Self {
        Self { parameters }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementErp {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let [parameters] = <[u8; 1]>::try_from(buf).map_err(|_| {
            DecodeError::from(format!(
                "Invalid ERP element, expecting 1 octet, got {buf:?}"
            ))
        })?;
        Ok(Self::new(Ieee80211ErpParameters::from_bits_retain(
            parameters,
        )))
    }
}

impl Emitable for Ieee80211ElementErp {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.parameters.bits());
        Ok(())
    }
}

/// Country element (IEEE 802.11-2024 9.4.2.7).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ElementCountry {
    /// The first two octets of the Country String field: the ISO 3166-1
    /// alpha-2 country code, such as `*b"US"`, or `*b"XX"` for a
    /// noncountry entity.
    pub country: [u8; 2],
    /// The third octet of the Country String field.
    pub environment: Ieee80211ElementCountryEnvironment,
    /// Triplet field: the Subband and Operating triplets, in order.
    pub triplets: Vec<Ieee80211ElementCountryTriplet>,
}

impl Ieee80211ElementCountry {
    pub fn new(
        country: [u8; 2],
        environment: Ieee80211ElementCountryEnvironment,
        triplets: Vec<Ieee80211ElementCountryTriplet>,
    ) -> Self {
        Self {
            country,
            environment,
            triplets,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementCountry {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        // IEEE 802.11-2024 9.4.2.7: the minimum size is 6 octets
        // (country string + environment) followed by triplets, plus an
        // optional zero padding octet to make the body length even.
        if buf.len() < 6 || buf.len() % 2 != 0 {
            return Err(format!(
                "Invalid Ieee80211ElementCountry length {}: {buf:?}",
                buf.len()
            )
            .into());
        }
        let mut triplets_len = buf.len() - 3;
        if triplets_len % 3 == 1 {
            if buf[buf.len() - 1] != 0 {
                return Err(format!(
                    "Invalid Ieee80211ElementCountry padding: {buf:?}"
                )
                .into());
            }
            triplets_len -= 1;
        } else if triplets_len % 3 != 0 {
            return Err(format!(
                "Invalid Ieee80211ElementCountry triplet length: {buf:?}"
            )
            .into());
        }
        let country = [buf[0], buf[1]];
        let environment = Ieee80211ElementCountryEnvironment::from(buf[2]);
        let mut triplets: Vec<Ieee80211ElementCountryTriplet> = Vec::new();
        for i in 0..(triplets_len / 3) {
            let payload = &buf[(i + 1) * 3..(i + 2) * 3];
            triplets.push(Ieee80211ElementCountryTriplet::parse(payload)?);
        }
        Ok(Self {
            country,
            environment,
            triplets,
        })
    }
}

impl Emitable for Ieee80211ElementCountry {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.triplets.is_empty() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "Country element requires at least one triplet",
            ));
        }
        append_bytes(out, &self.country);
        append_u8(out, self.environment.into());
        for triplet in self.triplets.iter() {
            triplet.emit_nested(out)?;
        }
        // IEEE 802.11-2024 9.4.2.7: a single zero padding octet is added when
        // needed so that the element length is evenly divisible by 2.
        let data_len = 3 + self.triplets.len() * 3;
        if data_len % 2 == 1 {
            append_u8(out, 0);
        }
        Ok(())
    }
}

/// The third octet of the Country String field (IEEE 802.11-2024 Annex C,
/// `dot11CountryString`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211ElementCountryEnvironment {
    Indoor,
    Outdoor,
    IndoorAndOutdoor,
    Noncountry,
    /// The Operating Class table number currently in use from Annex E,
    /// 1 for Table E-1 through 6 for Table E-6 (4 is the global operating
    /// classes of Table E-4, used in the 6 GHz band).
    OperatingClassTable(u8),
    /// Any other value.
    Other(u8),
}

impl From<Ieee80211ElementCountryEnvironment> for u8 {
    fn from(v: Ieee80211ElementCountryEnvironment) -> u8 {
        match v {
            Ieee80211ElementCountryEnvironment::IndoorAndOutdoor => b' ',
            Ieee80211ElementCountryEnvironment::Indoor => b'I',
            Ieee80211ElementCountryEnvironment::Outdoor => b'O',
            Ieee80211ElementCountryEnvironment::Noncountry => b'X',
            Ieee80211ElementCountryEnvironment::OperatingClassTable(d) => d,
            Ieee80211ElementCountryEnvironment::Other(d) => d,
        }
    }
}

impl From<u8> for Ieee80211ElementCountryEnvironment {
    fn from(d: u8) -> Self {
        match d {
            b' ' => Self::IndoorAndOutdoor,
            b'I' => Self::Indoor,
            b'O' => Self::Outdoor,
            b'X' => Self::Noncountry,
            1..=6 => Self::OperatingClassTable(d),
            _ => Self::Other(d),
        }
    }
}

const IEEE80211_COUNTRY_EXTENSION_ID: u8 = 201;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211ElementCountryTriplet {
    Subband(Ieee80211ElementSubBand),
    Operating(Ieee80211ElementOperating),
}

impl Emitable for Ieee80211ElementCountryTriplet {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Subband(v) => v.emit_nested(out),
            Self::Operating(v) => v.emit_nested(out),
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementCountryTriplet {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload = buf.as_ref();
        if payload.len() != 3 {
            return Err(format!(
                "Invalid buffer for Ieee80211ElementCountryTriplet, expecting \
                 [u8;3], but got {payload:?}"
            )
            .into());
        }
        if payload[0] >= IEEE80211_COUNTRY_EXTENSION_ID {
            Ok(Self::Operating(Ieee80211ElementOperating::from([
                payload[0], payload[1], payload[2],
            ])))
        } else {
            Ok(Self::Subband(Ieee80211ElementSubBand::from([
                payload[0], payload[1], payload[2],
            ])))
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211ElementSubBand {
    pub channel_start: u8,
    pub channel_count: u8,
    /// The Maximum Transmit Power Level field indicates the maximum power, in
    /// dBm, allowed to be transmitted
    pub max_power_level: i8,
}

impl Emitable for Ieee80211ElementSubBand {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.channel_start);
        append_u8(out, self.channel_count);
        append_u8(out, self.max_power_level as u8);
        Ok(())
    }
}

impl From<[u8; 3]> for Ieee80211ElementSubBand {
    fn from(buf: [u8; 3]) -> Self {
        Self {
            channel_start: buf[0],
            channel_count: buf[1],
            max_power_level: buf[2] as i8,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211ElementOperating {
    pub extension_id: u8,
    pub operating_class: u8,
    /// The `aAirPropagationTime` is `coverage_class` * 3 in μs for range
    /// between 0 - 31. Bigger than 31 is reserved.
    pub coverage_class: u8,
}

impl Emitable for Ieee80211ElementOperating {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.extension_id);
        append_u8(out, self.operating_class);
        append_u8(out, self.coverage_class);
        Ok(())
    }
}

impl From<[u8; 3]> for Ieee80211ElementOperating {
    fn from(buf: [u8; 3]) -> Self {
        Self {
            extension_id: buf[0],
            operating_class: buf[1],
            coverage_class: buf[2],
        }
    }
}

bitflags::bitflags! {
    /// RM Enabled Capabilities field of the RM Enabled Capabilities element
    /// (IEEE 802.11-2024 `Table 9-218`).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211RmEnabledCapabilities: u64 {
        const LinkMeasurement = 1 << 0;
        const NeighborReport = 1 << 1;
        const ParallelMeasurements = 1 << 2;
        const RepeatedMeasurements = 1 << 3;
        const BeaconPassiveMeasurement = 1 << 4;
        const BeaconActiveMeasurement = 1 << 5;
        const BeaconTableMeasurement = 1 << 6;
        const BeaconMeasurementReportingConditions = 1 << 7;
        const FrameMeasurement = 1 << 8;
        const ChannelLoadMeasurement = 1 << 9;
        const NoiseHistogramMeasurement = 1 << 10;
        const StatisticsMeasurement = 1 << 11;
        const LciMeasurement = 1 << 12;
        const LciAzimuth = 1 << 13;
        const TransmitStreamCategoryMeasurement = 1 << 14;
        const TriggeredTransmitStreamCategoryMeasurement = 1 << 15;
        const ApChannelReport = 1 << 16;
        const RmMib = 1 << 17;
        const OperatingChannelMaxMeasurementDuration = 0b111 << 18;
        const NonoperatingChannelMaxMeasurementDuration = 0b111 << 21;
        const MeasurementPilotCapability = 0b111 << 24;
        const MeasurementPilotTransmissionInformation = 1 << 27;
        const NeighborReportTsfOffset = 1 << 28;
        const RcpiMeasurement = 1 << 29;
        const RsniMeasurement = 1 << 30;
        const BssAverageAccessDelay = 1 << 31;
        const BssAvailableAdmissionCapacity = 1 << 32;
        const Antenna = 1 << 33;
        const FtmRangeReport = 1 << 34;
        const CivicLocationMeasurement = 1 << 35;
        const _ = !0;
    }
}

/// RM Enabled Capabilities element (IEEE 802.11-2024 9.4.2.43).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211ElementRmEnabledCapabilities {
    /// RM Enabled Capabilities field: the five-octet capability bit field.
    pub capabilities: Ieee80211RmEnabledCapabilities,
}

impl Ieee80211ElementRmEnabledCapabilities {
    pub fn new(capabilities: Ieee80211RmEnabledCapabilities) -> Self {
        Self { capabilities }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ElementRmEnabledCapabilities
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let [b0, b1, b2, b3, b4] = <[u8; 5]>::try_from(buf).map_err(|_| {
            DecodeError::from(format!(
                "Invalid RM Enabled Capabilities element, expecting 5 octets, \
                 got {buf:?}"
            ))
        })?;
        Ok(Self::new(Ieee80211RmEnabledCapabilities::from_bits_retain(
            u64::from_le_bytes([b0, b1, b2, b3, b4, 0, 0, 0]),
        )))
    }
}

impl Emitable for Ieee80211ElementRmEnabledCapabilities {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, &self.capabilities.bits().to_le_bytes()[..5]);
        Ok(())
    }
}

/// Robust Security Network Element
///
/// IEEE 802.11-2024: 9.4.2.23 RSNE
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211ElementRsn {
    pub version: u16,
    pub group_cipher: Option<Ieee80211CipherSuite>,
    pub pairwise_ciphers: Vec<Ieee80211CipherSuite>,
    /// Authentication Key Management(AKM) suits
    pub akm_suites: Vec<Ieee80211AkmSuite>,
    pub rsn_capabilities: Option<Ieee80211RsnCapabilities>,
    pub pmkids: Vec<Ieee80211Pmkid>,
    pub group_mgmt_cipher: Option<Ieee80211CipherSuite>,
}

impl Default for Ieee80211ElementRsn {
    fn default() -> Self {
        Self {
            version: 1,
            group_cipher: None,
            pairwise_ciphers: Vec::new(),
            akm_suites: Vec::new(),
            rsn_capabilities: None,
            pmkids: Vec::new(),
            group_mgmt_cipher: None,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementRsn {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload = buf.as_ref();
        // Per IEEE 802.11-2024 9.4.2.23.1 the RSNE contains up to and
        // including the mandatory 2-octet Version field; every field after it
        // is optional.
        if payload.len() < 2 {
            return Err(format!(
                "Invalid buffer length of Ieee80211ElementRsn, expecting at \
                 least 2, but got {payload:?}"
            )
            .into());
        }
        let mut ret = Self {
            version: u16::from_le_bytes([payload[0], payload[1]]),
            ..Default::default()
        };

        let mut offset = 2;

        if offset >= payload.len()
            || offset + Ieee80211CipherSuite::LENGTH > payload.len()
        {
            return Ok(ret);
        }

        ret.group_cipher = Some(Ieee80211CipherSuite::parse(
            &payload[offset..offset + Ieee80211CipherSuite::LENGTH],
        )?);
        offset += Ieee80211CipherSuite::LENGTH;

        if offset >= payload.len() || offset + 2 > payload.len() {
            return Ok(ret);
        }
        let pairwise_cipher_count =
            u16::from_le_bytes([payload[offset], payload[offset + 1]]) as usize;
        offset += 2;
        if offset >= payload.len() {
            return Ok(ret);
        }

        for _ in 0..pairwise_cipher_count {
            if offset + Ieee80211CipherSuite::LENGTH > payload.len() {
                return Ok(ret);
            }
            ret.pairwise_ciphers.push(Ieee80211CipherSuite::parse(
                &payload[offset..offset + Ieee80211CipherSuite::LENGTH],
            )?);
            offset += Ieee80211CipherSuite::LENGTH;
        }
        if offset >= payload.len() || offset + 2 > payload.len() {
            return Ok(ret);
        }
        let akm_count =
            u16::from_le_bytes([payload[offset], payload[offset + 1]]) as usize;
        offset += 2;
        if offset >= payload.len() {
            return Ok(ret);
        }
        for _ in 0..akm_count {
            if offset + Ieee80211AkmSuite::LENGTH > payload.len() {
                return Ok(ret);
            }
            ret.akm_suites.push(Ieee80211AkmSuite::parse(
                &payload[offset..offset + Ieee80211AkmSuite::LENGTH],
            )?);
            offset += Ieee80211AkmSuite::LENGTH;
        }
        if offset >= payload.len() || offset + 2 > payload.len() {
            return Ok(ret);
        }

        ret.rsn_capabilities = Some(Ieee80211RsnCapabilities::parse(
            &payload[offset..offset + 2],
        )?);
        offset += 2;

        if offset >= payload.len() || offset + 2 > payload.len() {
            return Ok(ret);
        }
        let pmkids_count =
            u16::from_le_bytes([payload[offset], payload[offset + 1]]) as usize;
        offset += 2;
        if offset >= payload.len() {
            return Ok(ret);
        }
        for _ in 0..pmkids_count {
            if offset + Ieee80211Pmkid::LENGTH > payload.len() {
                return Ok(ret);
            }
            ret.pmkids.push(Ieee80211Pmkid::parse(
                &payload[offset..offset + Ieee80211Pmkid::LENGTH],
            )?);
            offset += Ieee80211Pmkid::LENGTH;
        }

        if offset >= payload.len()
            || offset + Ieee80211CipherSuite::LENGTH > payload.len()
        {
            return Ok(ret);
        }

        ret.group_mgmt_cipher = Some(Ieee80211CipherSuite::parse(
            &payload[offset..offset + Ieee80211CipherSuite::LENGTH],
        )?);
        Ok(ret)
    }
}

impl Emitable for Ieee80211ElementRsn {
    /// Every field after the Version field is optional, but present only
    /// when all the fields before it are (IEEE 802.11-2024 9.4.2.23.1). An
    /// error is returned when a field is set after an absent one: a `None`
    /// or an empty pairwise cipher suite or AKM suite list.
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        // Whether the Group Data Cipher Suite, Pairwise Cipher Suite Count,
        // AKM Suite Count, RSN Capabilities and PMKID Count fields are
        // present. The PMKID Count field precedes a group management cipher
        // suite even when there is no PMKID.
        let present = [
            self.group_cipher.is_some(),
            !self.pairwise_ciphers.is_empty(),
            !self.akm_suites.is_empty(),
            self.rsn_capabilities.is_some(),
            !self.pmkids.is_empty() || self.group_mgmt_cipher.is_some(),
        ];
        if present.windows(2).any(|pair| !pair[0] && pair[1]) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("RSNE field set after an absent field: {self:?}"),
            ));
        }
        let count = |len: usize, field: &str| {
            u16::try_from(len).map_err(|_| {
                EncodeError::too_large(format!(
                    "RSNE {field} count {len} does not fit in its u16 field"
                ))
            })
        };
        let pairwise_count =
            count(self.pairwise_ciphers.len(), "pairwise cipher")?;
        let akm_count = count(self.akm_suites.len(), "AKM suite")?;
        let pmkid_count = count(self.pmkids.len(), "PMKID")?;
        append_u16_le(out, self.version);
        if let Some(cipher) = self.group_cipher {
            cipher.emit_nested(out)?;
        }
        if !self.pairwise_ciphers.is_empty() {
            append_u16_le(out, pairwise_count);
            for cipher in &self.pairwise_ciphers {
                cipher.emit_nested(out)?;
            }
        }
        if !self.akm_suites.is_empty() {
            append_u16_le(out, akm_count);
            for akm in &self.akm_suites {
                akm.emit_nested(out)?;
            }
        }
        if let Some(rsn_cap) = self.rsn_capabilities {
            rsn_cap.emit_nested(out)?;
        }
        if !self.pmkids.is_empty() || self.group_mgmt_cipher.is_some() {
            append_u16_le(out, pmkid_count);
            for pmkid in &self.pmkids {
                pmkid.emit_nested(out)?;
            }
            if let Some(cipher) = self.group_mgmt_cipher {
                cipher.emit_nested(out)?;
            }
        }
        Ok(())
    }
}

const fn suite(oui: u32, suite_type: u32) -> u32 {
    (oui << 8) | suite_type
}

const CIPHER_USE_GROUP: u32 = suite(0x000fac, 0);
const CIPHER_WEP_40: u32 = suite(0x000fac, 1);
const CIPHER_TKIP: u32 = suite(0x000fac, 2);
const CIPHER_CCMP_128: u32 = suite(0x000fac, 4);
const CIPHER_WEP_104: u32 = suite(0x000fac, 5);
const CIPHER_BIP_CMAC_128: u32 = suite(0x000fac, 6);
const CIPHER_GROUP_ADDRESSED_TRAFFIC_NOT_ALLOWED: u32 = suite(0x000fac, 7);
const CIPHER_GCMP_128: u32 = suite(0x000fac, 8);
const CIPHER_GCMP_256: u32 = suite(0x000fac, 9);
const CIPHER_CCMP_256: u32 = suite(0x000fac, 10);
const CIPHER_BIP_GMAC_128: u32 = suite(0x000fac, 11);
const CIPHER_BIP_GMAC_256: u32 = suite(0x000fac, 12);
const CIPHER_BIP_CMAC_256: u32 = suite(0x000fac, 13);
// WAPI SMS4 (OUI 00-14-72, suite type 1). Not part of IEEE 802.11-2024
// Table 9-188; the Linux kernel defines it as `WLAN_CIPHER_SUITE_SMS4`.
const CIPHER_SMS4: u32 = suite(0x001472, 1);

#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum Ieee80211CipherSuite {
    UseGroup,
    /// Reserved in IEEE 802.11-2024 (Table 9-188); kept for legacy
    /// WPA/WPA2 compatibility.
    Wep40,
    Tkip,
    // The 802.11-2020 said only non-DMG default to CCMP-128.
    // But considering 60G 802.11ad(DMG) is rarely used, it is reasonable to
    // assume Ccmp128 is default
    #[default]
    Ccmp128,
    /// Reserved in IEEE 802.11-2024 (Table 9-188); kept for legacy
    /// WPA/WPA2 compatibility.
    Wep104,
    BipCmac128,
    GroupAddressedTrafficNotAllowed,
    Gcmp128,
    Gcmp256,
    Ccmp256,
    BipGmac128,
    BipGmac256,
    BipCmac256,
    /// WAPI SMS4 (`00-14-72:1`), defined by the kernel as
    /// `WLAN_CIPHER_SUITE_SMS4`.
    Sms4,
    Other(u32),
}

impl From<u32> for Ieee80211CipherSuite {
    fn from(d: u32) -> Self {
        match d {
            CIPHER_USE_GROUP => Self::UseGroup,
            CIPHER_WEP_40 => Self::Wep40,
            CIPHER_TKIP => Self::Tkip,
            CIPHER_CCMP_128 => Self::Ccmp128,
            CIPHER_WEP_104 => Self::Wep104,
            CIPHER_BIP_CMAC_128 => Self::BipCmac128,
            CIPHER_GROUP_ADDRESSED_TRAFFIC_NOT_ALLOWED => {
                Self::GroupAddressedTrafficNotAllowed
            }
            CIPHER_GCMP_128 => Self::Gcmp128,
            CIPHER_GCMP_256 => Self::Gcmp256,
            CIPHER_CCMP_256 => Self::Ccmp256,
            CIPHER_BIP_GMAC_128 => Self::BipGmac128,
            CIPHER_BIP_GMAC_256 => Self::BipGmac256,
            CIPHER_BIP_CMAC_256 => Self::BipCmac256,
            CIPHER_SMS4 => Self::Sms4,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211CipherSuite> for u32 {
    fn from(v: Ieee80211CipherSuite) -> u32 {
        match v {
            Ieee80211CipherSuite::UseGroup => CIPHER_USE_GROUP,
            Ieee80211CipherSuite::Wep40 => CIPHER_WEP_40,
            Ieee80211CipherSuite::Tkip => CIPHER_TKIP,
            Ieee80211CipherSuite::Ccmp128 => CIPHER_CCMP_128,
            Ieee80211CipherSuite::Wep104 => CIPHER_WEP_104,
            Ieee80211CipherSuite::BipCmac128 => CIPHER_BIP_CMAC_128,
            Ieee80211CipherSuite::GroupAddressedTrafficNotAllowed => {
                CIPHER_GROUP_ADDRESSED_TRAFFIC_NOT_ALLOWED
            }
            Ieee80211CipherSuite::Gcmp128 => CIPHER_GCMP_128,
            Ieee80211CipherSuite::Gcmp256 => CIPHER_GCMP_256,
            Ieee80211CipherSuite::Ccmp256 => CIPHER_CCMP_256,
            Ieee80211CipherSuite::BipGmac128 => CIPHER_BIP_GMAC_128,
            Ieee80211CipherSuite::BipGmac256 => CIPHER_BIP_GMAC_256,
            Ieee80211CipherSuite::BipCmac256 => CIPHER_BIP_CMAC_256,
            Ieee80211CipherSuite::Sms4 => CIPHER_SMS4,
            Ieee80211CipherSuite::Other(d) => d,
        }
    }
}

impl Ieee80211CipherSuite {
    pub const LENGTH: usize = 4;
}

/// A cipher suite selector of an element: the OUI or CID followed by the
/// Suite Type (IEEE 802.11-2024 Figure 9-368).
impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211CipherSuite {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload = buf.as_ref();
        if payload.len() < 4 {
            Err(format!(
                "Invalid buffer length for Ieee80211CipherSuite, expecting 4, \
                 but got {payload:?}"
            )
            .into())
        } else {
            Ok(u32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ])
            .into())
        }
    }
}

impl Emitable for Ieee80211CipherSuite {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32_be(out, u32::from(*self));
        Ok(())
    }
}

const AKM_1X: u32 = suite(0x000fac, 1);
const AKM_PSK: u32 = suite(0x000fac, 2);
const AKM_FT_1X: u32 = suite(0x000fac, 3);
const AKM_FT_PSK: u32 = suite(0x000fac, 4);
const AKM_1X_SHA256: u32 = suite(0x000fac, 5);
const AKM_PSK_SHA256: u32 = suite(0x000fac, 6);
const AKM_TDLS: u32 = suite(0x000fac, 7);
const AKM_SAE: u32 = suite(0x000fac, 8);
const AKM_FT_SAE: u32 = suite(0x000fac, 9);
const AKM_AP_PEER_KEY: u32 = suite(0x000fac, 10);
const AKM_1X_SUITB: u32 = suite(0x000fac, 11);
const AKM_1X_CNSA: u32 = suite(0x000fac, 12);
const AKM_FT_1X_SHA384_SUITE_B: u32 = suite(0x000fac, 13);
const AKM_FILS_SHA256_AES_SIV256_OR_1X: u32 = suite(0x000fac, 14);
const AKM_FILS_SHA384_AES_SIV512_OR_1X: u32 = suite(0x000fac, 15);
const AKM_FT_FILS_SHA256_AES_SIV256_OR_1X: u32 = suite(0x000fac, 16);
const AKM_FT_FILS_SHA384_AES_SIV512_OR_1X: u32 = suite(0x000fac, 17);
const AKM_OWE: u32 = suite(0x000fac, 18);
const AKM_FT_PSK_SHA384: u32 = suite(0x000fac, 19);
const AKM_PSK_SHA384: u32 = suite(0x000fac, 20);
const AKM_PASN: u32 = suite(0x000fac, 21);
const AKM_FT_1X_SHA384: u32 = suite(0x000fac, 22);
const AKM_1X_SHA384: u32 = suite(0x000fac, 23);
const AKM_SAE_GROUP_HASH: u32 = suite(0x000fac, 24);
const AKM_FT_SAE_GROUP_HASH: u32 = suite(0x000fac, 25);

/// Authentication Key Management Suite
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211AkmSuite {
    Ieee8021x,
    Psk,
    FtIeee8021x,
    FtPsk,
    Ieee8021xSha256,
    PskSha256,
    Tdls,
    Sae,
    FtSae,
    ApPeerKey,
    Ieee8021xSuiteB,
    Ieee8021xCnsa,
    FtIeee8021xSha384SuiteB,
    FilsSha256AesSiv256OrIeee8021x,
    FilsSha384AesSiv512OrIeee8021x,
    FtFilsSha256AesSiv256OrIeee8021x,
    FtFilsSha384AesSiv512OrIeee8021x,
    Owe,
    FtPskSha384,
    PskSha384,
    Pasn,
    FtIeee8021xSha384,
    Ieee8021xSha384,
    // Defined in WPA 3 as 00-0F-AC:24
    SaeGroupDependentHash,
    // Defined in WPA 3 as 00-0F-AC:25
    FtSaeGroupDependentHash,
    Other(u32),
}

impl From<u32> for Ieee80211AkmSuite {
    fn from(d: u32) -> Self {
        match d {
            AKM_1X => Self::Ieee8021x,
            AKM_PSK => Self::Psk,
            AKM_FT_1X => Self::FtIeee8021x,
            AKM_FT_PSK => Self::FtPsk,
            AKM_1X_SHA256 => Self::Ieee8021xSha256,
            AKM_PSK_SHA256 => Self::PskSha256,
            AKM_TDLS => Self::Tdls,
            AKM_SAE => Self::Sae,
            AKM_FT_SAE => Self::FtSae,
            AKM_AP_PEER_KEY => Self::ApPeerKey,
            AKM_1X_SUITB => Self::Ieee8021xSuiteB,
            AKM_1X_CNSA => Self::Ieee8021xCnsa,
            AKM_FT_1X_SHA384_SUITE_B => Self::FtIeee8021xSha384SuiteB,
            AKM_FILS_SHA256_AES_SIV256_OR_1X => {
                Self::FilsSha256AesSiv256OrIeee8021x
            }
            AKM_FILS_SHA384_AES_SIV512_OR_1X => {
                Self::FilsSha384AesSiv512OrIeee8021x
            }
            AKM_FT_FILS_SHA256_AES_SIV256_OR_1X => {
                Self::FtFilsSha256AesSiv256OrIeee8021x
            }
            AKM_FT_FILS_SHA384_AES_SIV512_OR_1X => {
                Self::FtFilsSha384AesSiv512OrIeee8021x
            }
            AKM_OWE => Self::Owe,
            AKM_FT_PSK_SHA384 => Self::FtPskSha384,
            AKM_PSK_SHA384 => Self::PskSha384,
            AKM_PASN => Self::Pasn,
            AKM_FT_1X_SHA384 => Self::FtIeee8021xSha384,
            AKM_1X_SHA384 => Self::Ieee8021xSha384,
            AKM_SAE_GROUP_HASH => Self::SaeGroupDependentHash,
            AKM_FT_SAE_GROUP_HASH => Self::FtSaeGroupDependentHash,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211AkmSuite> for u32 {
    fn from(v: Ieee80211AkmSuite) -> u32 {
        match v {
            Ieee80211AkmSuite::Ieee8021x => AKM_1X,
            Ieee80211AkmSuite::Psk => AKM_PSK,
            Ieee80211AkmSuite::FtIeee8021x => AKM_FT_1X,
            Ieee80211AkmSuite::FtPsk => AKM_FT_PSK,
            Ieee80211AkmSuite::Ieee8021xSha256 => AKM_1X_SHA256,
            Ieee80211AkmSuite::PskSha256 => AKM_PSK_SHA256,
            Ieee80211AkmSuite::Tdls => AKM_TDLS,
            Ieee80211AkmSuite::Sae => AKM_SAE,
            Ieee80211AkmSuite::FtSae => AKM_FT_SAE,
            Ieee80211AkmSuite::ApPeerKey => AKM_AP_PEER_KEY,
            Ieee80211AkmSuite::Ieee8021xSuiteB => AKM_1X_SUITB,
            Ieee80211AkmSuite::Ieee8021xCnsa => AKM_1X_CNSA,
            Ieee80211AkmSuite::FtIeee8021xSha384SuiteB => {
                AKM_FT_1X_SHA384_SUITE_B
            }
            Ieee80211AkmSuite::FilsSha256AesSiv256OrIeee8021x => {
                AKM_FILS_SHA256_AES_SIV256_OR_1X
            }
            Ieee80211AkmSuite::FilsSha384AesSiv512OrIeee8021x => {
                AKM_FILS_SHA384_AES_SIV512_OR_1X
            }
            Ieee80211AkmSuite::FtFilsSha256AesSiv256OrIeee8021x => {
                AKM_FT_FILS_SHA256_AES_SIV256_OR_1X
            }
            Ieee80211AkmSuite::FtFilsSha384AesSiv512OrIeee8021x => {
                AKM_FT_FILS_SHA384_AES_SIV512_OR_1X
            }
            Ieee80211AkmSuite::Owe => AKM_OWE,
            Ieee80211AkmSuite::FtPskSha384 => AKM_FT_PSK_SHA384,
            Ieee80211AkmSuite::PskSha384 => AKM_PSK_SHA384,
            Ieee80211AkmSuite::Pasn => AKM_PASN,
            Ieee80211AkmSuite::FtIeee8021xSha384 => AKM_FT_1X_SHA384,
            Ieee80211AkmSuite::Ieee8021xSha384 => AKM_1X_SHA384,
            Ieee80211AkmSuite::SaeGroupDependentHash => AKM_SAE_GROUP_HASH,
            Ieee80211AkmSuite::FtSaeGroupDependentHash => AKM_FT_SAE_GROUP_HASH,
            Ieee80211AkmSuite::Other(d) => d,
        }
    }
}
impl Ieee80211AkmSuite {
    pub const LENGTH: usize = 4;
}

/// An AKM suite selector of an element: the OUI or CID followed by the Suite
/// Type (IEEE 802.11-2024 Figure 9-368).
impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211AkmSuite {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload = buf.as_ref();
        if payload.len() < 4 {
            Err(format!(
                "Invalid buffer length for Ieee80211AkmSuite, expecting 4, \
                 but got {payload:?}"
            )
            .into())
        } else {
            Ok(u32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ])
            .into())
        }
    }
}

impl Emitable for Ieee80211AkmSuite {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32_be(out, u32::from(*self));
        Ok(())
    }
}

const RSN_CAP_PRE_AUTH: u16 = 1 << 0;
const RSN_CAP_PTKSA_REPLAY_COUNT_2: u16 = 1 << 2;
const RSN_CAP_PTKSA_REPLAY_COUNT_4: u16 = 1 << 3;
const RSN_CAP_GTKSA_REPLAY_COUNT_2: u16 = 1 << 4;
const RSN_CAP_GTKSA_REPLAY_COUNT_4: u16 = 1 << 5;
const RSN_CAP_MFPR: u16 = 1 << 6;
const RSN_CAP_MFPC: u16 = 1 << 7;
const RSN_CAP_JOINT_MULTI_BAND_RSNA: u16 = 1 << 8;
const RSN_CAP_PEER_KEY_ENABLED: u16 = 1 << 9;
const RSN_CAP_BIP_COMPACT_ENCAPSULATION: u16 = 1 << 12;
const RSN_CAP_EXTENDED_KEY_ID_PTKSA: u16 = 1 << 13;
const RSN_CAP_OCVC: u16 = 1 << 14;

bitflags::bitflags! {
    /// If not bands are set, it means don't care and the device will decide
    /// what to use
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211RsnCapabilities: u16 {
        /// Indicates the AP support preauthentication.
        const PreAuth = RSN_CAP_PRE_AUTH;
        /// When Both PtksaReplayCount2 and PtksaReplayCount4 are set,
        /// it means 16 replay counters per PTKSA.
        /// When Neither PtksaReplayCount2 or PtksaReplayCount4 is set,
        /// it means 1 reply counter per PTKSA
        const PtksaReplayCount2 = RSN_CAP_PTKSA_REPLAY_COUNT_2;
        const PtksaReplayCount4 = RSN_CAP_PTKSA_REPLAY_COUNT_4;
        /// When Both GtksaReplayCount2 and GtksaReplayCount4 are set,
        /// it means 16 replay counters per GTKSA.
        /// When Neither GtksaReplayCount2 or GtksaReplayCount4 is set,
        /// it means 1 reply counter per GTKSA
        const GtksaReplayCount2 = RSN_CAP_GTKSA_REPLAY_COUNT_2;
        const GtksaReplayCount4 = RSN_CAP_GTKSA_REPLAY_COUNT_4;
        /// Indicates STA advertise that protection of robust Management frames
        /// is mandatory
        const Mfpr = RSN_CAP_MFPR;
        /// Indicates STA protection of robust Management frames is enabled.
        const Mfpc = RSN_CAP_MFPC;
        /// Joint Multi-band RSNA.
        /// Indicate a STA supports the Joint Multi-band RSNA.
        const JointMultiBandRsna = RSN_CAP_JOINT_MULTI_BAND_RSNA;
        /// An AP indicate it supports PeerKey handshake
        const PeerKeyEnabled = RSN_CAP_PEER_KEY_ENABLED;
        /// BIP Compact Encapsulation (S1G).
        const BipCompactEncapsulation = RSN_CAP_BIP_COMPACT_ENCAPSULATION;
        /// Extended Key ID for Individually Addressed Frames.
        /// Indicate that the STA supports Key ID values in the range 0 to 1 for
        /// a PTKSA when the cipher suite is CCMP or GCMP.
        /// When unset, indicates that the STA only supports Key ID 0 for a
        /// PTKSA
        const ExtendedKeyIdPtksa = RSN_CAP_EXTENDED_KEY_ID_PTKSA;
        /// Indicates the STA supports operating channel validation by including
        /// Operating Channel Information (OCI) in RSNA exchanges and validates
        /// the information when received from another STA that indicated this
        /// capability.
        const Ocvc = RSN_CAP_OCVC;
        const _ = !0;
    }
}

impl Ieee80211RsnCapabilities {
    pub const LENGTH: usize = 2;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211RsnCapabilities {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let raw = buf.as_ref();
        Ok(Self::from_bits_retain(
            parse_u16_le(raw)
                .context("Invalid Ieee80211RsnCapabilities payload")?,
        ))
    }
}

impl Emitable for Ieee80211RsnCapabilities {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16_le(out, self.bits());
        Ok(())
    }
}

// Extended RSN Capabilities bit positions (within the field, where bits 0-3
// are the Field length subfield and bits 4+ are capabilities). Per IEEE Std
// 802.11-2024 Table 9-373 (Extended RSN Capabilities field). Bit 6 is
// allocated to the Wi-Fi Alliance (used for SAE-PK).
//
// The Field length subfield (n - 1) is 4 bits, so the field is at most 16
// octets (128 bits); the capabilities are therefore stored in a u128.
const RSNX_CAP_PROTECTED_TWT: u128 = 1 << 4;
const RSNX_CAP_SAE_H2E: u128 = 1 << 5;
const RSNX_CAP_SAE_PK: u128 = 1 << 6;
const RSNX_CAP_PROTECTED_WUR_FRAME: u128 = 1 << 7;
const RSNX_CAP_SECURE_LTF: u128 = 1 << 8;
const RSNX_CAP_SECURE_RTT: u128 = 1 << 9;
const RSNX_CAP_URNM_MFPR_X20: u128 = 1 << 10;
const RSNX_CAP_PROTECTED_ANNOUNCE: u128 = 1 << 11;
const RSNX_CAP_PBAC: u128 = 1 << 12;
const RSNX_CAP_EXTENDED_S1G_ACTION_PROTECTION: u128 = 1 << 13;
const RSNX_CAP_SPP_A_MSDU_CAPABLE: u128 = 1 << 14;
const RSNX_CAP_URNM_MFPR: u128 = 1 << 15;
const RSNX_CAP_SSID_PROTECTION: u128 = 1 << 21;
const RSNX_CAP_QMF_ACI_UNMASK: u128 = 1 << 22;

/// Maximum length of the Extended RSN Capabilities field in octets (the 4-bit
/// Field length subfield holds n - 1, so n is at most 16).
const RSNX_FIELD_MAX_OCTETS: usize = 16;

// Mask of the Field length subfield (low nibble of the first octet); not part
// of the capability bits.
const RSNX_FIELD_LEN_MASK: u128 = 0x0000_000F;

bitflags::bitflags! {
    /// Extended RSN Capabilities, carried in the RSNXE (RSN Extension
    /// element). Bits are defined in IEEE Std 802.11-2024 Table 9-373.
    ///
    /// A `u128` backing type is used because the Extended RSN Capabilities
    /// field is variable length: its first 4 bits are the Field length
    /// subfield holding `n - 1`, where `n` is the field length in octets. With
    /// a 4-bit subfield, `n` is at most 16 octets = 128 bits, so a `u128` can
    /// represent every possible capability bit (a `u32` could not).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211RsnExtCapabilities: u128 {
        /// Protected TWT Operations Support (bit 4).
        const ProtectedTwt = RSNX_CAP_PROTECTED_TWT;
        /// SAE Hash-to-element (H2E) password derivation supported (bit 5).
        const SaeH2e = RSNX_CAP_SAE_H2E;
        /// SAE Public Key (SAE-PK) supported (bit 6, Wi-Fi Alliance).
        const SaePk = RSNX_CAP_SAE_PK;
        /// Protected WUR Frame Support (bit 7).
        const ProtectedWurFrame = RSNX_CAP_PROTECTED_WUR_FRAME;
        /// Secure HE-LTF Support (bit 8).
        const SecureLtf = RSNX_CAP_SECURE_LTF;
        /// Secure RTT Support (bit 9).
        const SecureRtt = RSNX_CAP_SECURE_RTT;
        /// URNM-MFPR-X20 (bit 10): unassociated range negotiation/measurement,
        /// management frame protection required (dot11RSTARequiresPMF = 1).
        const UrnmMfprX20 = RSNX_CAP_URNM_MFPR_X20;
        /// Protected Announce Support (bit 11).
        const ProtectedAnnounce = RSNX_CAP_PROTECTED_ANNOUNCE;
        /// Protected Block Ack Agreement Capable (PBAC) (bit 12).
        const Pbac = RSNX_CAP_PBAC;
        /// Extended S1G Action Protection (bit 13).
        const ExtendedS1gActionProtection =
            RSNX_CAP_EXTENDED_S1G_ACTION_PROTECTION;
        /// SPP A-MSDU Capable (bit 14).
        const SppAMsduCapable = RSNX_CAP_SPP_A_MSDU_CAPABLE;
        /// URNM-MFPR (bit 15): unassociated range negotiation/measurement,
        /// management frame protection required (dot11RSTARequiresPMF = 2).
        const UrnmMfpr = RSNX_CAP_URNM_MFPR;
        /// SSID Protection in the 4-way handshake supported (bit 21).
        const SsidProtection = RSNX_CAP_SSID_PROTECTION;
        /// QMF ACI Subfield Unmask Support (bit 22).
        const QmfAciUnmask = RSNX_CAP_QMF_ACI_UNMASK;
        const _ = !0;
    }
}

/// RSN Extension element (RSNXE), IEEE 802.11 element id 244.
///
/// Carries the Extended RSN Capabilities; for WPA3 the most relevant bit is
/// [`Ieee80211RsnExtCapabilities::SaeH2e`]. The Field length subfield in the
/// low nibble of the first octet is computed automatically from the capability
/// bits and need not be set by the caller.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub struct Ieee80211ElementRsnExt {
    pub capabilities: Ieee80211RsnExtCapabilities,
}

impl Ieee80211ElementRsnExt {
    /// Number of octets of the Extended RSN Capabilities field needed to hold
    /// the set capability bits (at least 1, at most [`RSNX_FIELD_MAX_OCTETS`]).
    fn octet_len(&self) -> usize {
        let caps = self.capabilities.bits() & !RSNX_FIELD_LEN_MASK;
        if caps == 0 {
            1
        } else {
            ((127 - caps.leading_zeros()) as usize / 8 + 1)
                .min(RSNX_FIELD_MAX_OCTETS)
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementRsnExt {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload = buf.as_ref();
        if payload.is_empty() {
            return Err(format!(
                "Invalid Ieee80211ElementRsnExt payload {payload:?}"
            )
            .into());
        }
        // The authoritative field length is the Field length subfield (low 4
        // bits of the first octet) plus 1, capped at the 16-octet maximum.
        // Trust it over the slice length so trailing padding / extra bytes are
        // not misparsed as higher-order capability bits.
        let n = ((payload[0] & RSNX_FIELD_LEN_MASK as u8) as usize + 1)
            .min(RSNX_FIELD_MAX_OCTETS);
        if payload.len() < n {
            return Err(format!(
                "Invalid Ieee80211ElementRsnExt payload {payload:?}: field \
                 length requires {n} octets"
            )
            .into());
        }
        let mut raw = [0u8; RSNX_FIELD_MAX_OCTETS];
        raw[..n].copy_from_slice(&payload[..n]);
        // Drop the Field length subfield (low nibble); keep the capabilities.
        let bits = u128::from_le_bytes(raw) & !RSNX_FIELD_LEN_MASK;
        Ok(Self {
            capabilities: Ieee80211RsnExtCapabilities::from_bits_retain(bits),
        })
    }
}

impl Emitable for Ieee80211ElementRsnExt {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let octets = self.octet_len();
        let caps = self.capabilities.bits() & !RSNX_FIELD_LEN_MASK;
        let field = caps | ((octets as u128 - 1) & RSNX_FIELD_LEN_MASK);
        append_bytes(out, &field.to_le_bytes()[..octets]);
        Ok(())
    }
}

/// Pairwise Master Key Identifier (PMKID)
///
/// IEEE 802.11-2024: 9.4.2.23.5 PMKID
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Ieee80211Pmkid(pub [u8; 16]);

impl Ieee80211Pmkid {
    pub const LENGTH: usize = 16;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211Pmkid {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload = buf.as_ref();
        if payload.len() != Self::LENGTH {
            Err(format!(
                "Invalid buffer length for Ieee80211Pmkid, expecting {}, but \
                 got {payload:?}",
                Self::LENGTH
            )
            .into())
        } else {
            let mut raw = [0u8; Self::LENGTH];
            raw.copy_from_slice(payload);
            Ok(Self(raw))
        }
    }
}

impl Emitable for Ieee80211Pmkid {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, &self.0);
        Ok(())
    }
}
