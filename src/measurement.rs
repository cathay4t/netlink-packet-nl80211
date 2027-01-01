// SPDX-License-Identifier: MIT

//! Measurement Request and Measurement Report element payloads (IEEE
//! 802.11-2024 9.4.2.19 and 9.4.2.20).

use netlink_packet_core::{
    append_u8, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};

use crate::element::Ieee80211ElementBuffer;

/// Measurement Type field of a Measurement Request or Measurement Report
/// element (IEEE 802.11-2024 Tables 9-136 and 9-163).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211MeasurementType {
    Basic,
    Cca,
    RpiHistogram,
    ChannelLoad,
    NoiseHistogram,
    Beacon,
    Frame,
    StaStatistics,
    Lci,
    TransmitStreamCategory,
    MulticastDiagnostics,
    LocationCivic,
    LocationIdentifier,
    DirectionalChannelQuality,
    DirectionalMeasurement,
    DirectionalStatistics,
    FtmRange,
    NeighboringDmgAps,
    MeasurementPause,
    /// A reserved or unmodelled value.
    Other(u8),
}

impl From<u8> for Ieee80211MeasurementType {
    fn from(d: u8) -> Self {
        match d {
            0 => Self::Basic,
            1 => Self::Cca,
            2 => Self::RpiHistogram,
            3 => Self::ChannelLoad,
            4 => Self::NoiseHistogram,
            5 => Self::Beacon,
            6 => Self::Frame,
            7 => Self::StaStatistics,
            8 => Self::Lci,
            9 => Self::TransmitStreamCategory,
            10 => Self::MulticastDiagnostics,
            11 => Self::LocationCivic,
            12 => Self::LocationIdentifier,
            13 => Self::DirectionalChannelQuality,
            14 => Self::DirectionalMeasurement,
            15 => Self::DirectionalStatistics,
            16 => Self::FtmRange,
            17 => Self::NeighboringDmgAps,
            255 => Self::MeasurementPause,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211MeasurementType> for u8 {
    fn from(v: Ieee80211MeasurementType) -> u8 {
        match v {
            Ieee80211MeasurementType::Basic => 0,
            Ieee80211MeasurementType::Cca => 1,
            Ieee80211MeasurementType::RpiHistogram => 2,
            Ieee80211MeasurementType::ChannelLoad => 3,
            Ieee80211MeasurementType::NoiseHistogram => 4,
            Ieee80211MeasurementType::Beacon => 5,
            Ieee80211MeasurementType::Frame => 6,
            Ieee80211MeasurementType::StaStatistics => 7,
            Ieee80211MeasurementType::Lci => 8,
            Ieee80211MeasurementType::TransmitStreamCategory => 9,
            Ieee80211MeasurementType::MulticastDiagnostics => 10,
            Ieee80211MeasurementType::LocationCivic => 11,
            Ieee80211MeasurementType::LocationIdentifier => 12,
            Ieee80211MeasurementType::DirectionalChannelQuality => 13,
            Ieee80211MeasurementType::DirectionalMeasurement => 14,
            Ieee80211MeasurementType::DirectionalStatistics => 15,
            Ieee80211MeasurementType::FtmRange => 16,
            Ieee80211MeasurementType::NeighboringDmgAps => 17,
            Ieee80211MeasurementType::MeasurementPause => 255,
            Ieee80211MeasurementType::Other(d) => d,
        }
    }
}

bitflags::bitflags! {
    /// Measurement Request Mode field (IEEE 802.11-2024 `Figure 9-242`).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211MeasurementRequestMode: u8 {
        /// Parallel (B0): start with the next measurement request.
        const Parallel = 1 << 0;
        /// Enable (B1): control measurement requests and reports.
        const Enable = 1 << 1;
        /// Request (B2): enable or disable measurement requests.
        const Request = 1 << 2;
        /// Report (B3): enable or disable measurement reports.
        const Report = 1 << 3;
        /// Duration Mandatory (B4): the requested duration is mandatory.
        const DurationMandatory = 1 << 4;
        const _ = !0;
    }

    /// Measurement Report Mode field (IEEE 802.11-2024 `Figure 9-290`).
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211MeasurementReportMode: u8 {
        /// Late (B0): the request arrived too late.
        const Late = 1 << 0;
        /// Incapable (B1): the STA is incapable of the measurement.
        const Incapable = 1 << 1;
        /// Refused (B2): the STA refuses the measurement.
        const Refused = 1 << 2;
        const _ = !0;
    }
}

/// Location Subject field of LCI and Location Civic requests (IEEE
/// 802.11-2024 `Table 9-148`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211LocationSubject {
    Local,
    Remote,
    ThirdParty,
    Other(u8),
}

impl From<u8> for Ieee80211LocationSubject {
    fn from(d: u8) -> Self {
        match d {
            0 => Self::Local,
            1 => Self::Remote,
            2 => Self::ThirdParty,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211LocationSubject> for u8 {
    fn from(v: Ieee80211LocationSubject) -> u8 {
        match v {
            Ieee80211LocationSubject::Local => 0,
            Ieee80211LocationSubject::Remote => 1,
            Ieee80211LocationSubject::ThirdParty => 2,
            Ieee80211LocationSubject::Other(d) => d,
        }
    }
}

/// Civic Location Type field (IEEE 802.11-2024 `Table 9-154`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211CivicLocationType {
    IetfRfc4776,
    VendorSpecific,
    Other(u8),
}

impl From<u8> for Ieee80211CivicLocationType {
    fn from(d: u8) -> Self {
        match d {
            0 => Self::IetfRfc4776,
            1 => Self::VendorSpecific,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211CivicLocationType> for u8 {
    fn from(v: Ieee80211CivicLocationType) -> u8 {
        match v {
            Ieee80211CivicLocationType::IetfRfc4776 => 0,
            Ieee80211CivicLocationType::VendorSpecific => 1,
            Ieee80211CivicLocationType::Other(d) => d,
        }
    }
}

/// Location Service Interval Units field (IEEE 802.11-2024 `Table 9-155`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211LocationServiceIntervalUnits {
    Seconds,
    Minutes,
    Hours,
    Other(u8),
}

impl From<u8> for Ieee80211LocationServiceIntervalUnits {
    fn from(d: u8) -> Self {
        match d {
            0 => Self::Seconds,
            1 => Self::Minutes,
            2 => Self::Hours,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211LocationServiceIntervalUnits> for u8 {
    fn from(v: Ieee80211LocationServiceIntervalUnits) -> u8 {
        match v {
            Ieee80211LocationServiceIntervalUnits::Seconds => 0,
            Ieee80211LocationServiceIntervalUnits::Minutes => 1,
            Ieee80211LocationServiceIntervalUnits::Hours => 2,
            Ieee80211LocationServiceIntervalUnits::Other(d) => d,
        }
    }
}

/// A subelement of a Measurement Request or Measurement Report field,
/// with its Subelement ID and Data field (IEEE 802.11-2024 9.4.3).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211MeasurementSubelement {
    /// Subelement ID.
    pub id: u8,
    /// Data field.
    pub data: Vec<u8>,
}

impl Ieee80211MeasurementSubelement {
    pub fn new(id: u8, data: Vec<u8>) -> Self {
        Self { id, data }
    }
}

fn parse_subelements(
    mut rest: &[u8],
) -> Result<Vec<Ieee80211MeasurementSubelement>, DecodeError> {
    let mut ret = Vec::new();
    while !rest.is_empty() {
        let (header, data) = Ieee80211ElementBuffer::split(rest)?;
        ret.push(Ieee80211MeasurementSubelement::new(
            header.element_id,
            data.to_vec(),
        ));
        rest = &rest[header.buffer_len()..];
    }
    Ok(ret)
}

fn emit_subelement(
    id: u8,
    data: &[u8],
    out: &mut EmitWriter<'_>,
) -> Result<(), EncodeError> {
    let len = u8::try_from(data.len()).map_err(|_| {
        EncodeError::too_large(format!(
            "Measurement subelement {id} data of {} octets does not fit in \
             its Length field",
            data.len()
        ))
    })?;
    append_u8(out, id);
    append_u8(out, len);
    out.extend_from_slice(data);
    Ok(())
}

fn emit_subelements(
    subelements: &[Ieee80211MeasurementSubelement],
    out: &mut EmitWriter<'_>,
) -> Result<(), EncodeError> {
    for subelement in subelements {
        emit_subelement(subelement.id, &subelement.data, out)?;
    }
    Ok(())
}

/// Measurement Request field of an LCI request (IEEE 802.11-2024
/// `Figure 9-260`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211LciMeasurementRequest {
    /// Location Subject field.
    pub location_subject: Ieee80211LocationSubject,
    /// Optional Subelements field.
    pub subelements: Vec<Ieee80211MeasurementSubelement>,
}

impl Ieee80211LciMeasurementRequest {
    pub fn new(
        location_subject: Ieee80211LocationSubject,
        subelements: Vec<Ieee80211MeasurementSubelement>,
    ) -> Self {
        Self {
            location_subject,
            subelements,
        }
    }

    /// The Maximum Age field of the Maximum Age subelement, if present.
    pub fn maximum_age(&self) -> Option<u16> {
        self.subelements.iter().find_map(|subelement| {
            if subelement.id == 4 {
                <[u8; 2]>::try_from(subelement.data.as_slice())
                    .ok()
                    .map(u16::from_le_bytes)
            } else {
                None
            }
        })
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211LciMeasurementRequest {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&location_subject, rest) = buf.split_first().ok_or_else(|| {
            DecodeError::from(
                "Invalid LCI Measurement Request field: missing Location \
                 Subject field",
            )
        })?;
        Ok(Self {
            location_subject: location_subject.into(),
            subelements: parse_subelements(rest)?,
        })
    }
}

impl Emitable for Ieee80211LciMeasurementRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.location_subject.into());
        emit_subelements(&self.subelements, out)
    }
}

/// Measurement Request field of a Location Civic request (IEEE
/// 802.11-2024 `Figure 9-276`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211LocationCivicMeasurementRequest {
    /// Location Subject field.
    pub location_subject: Ieee80211LocationSubject,
    /// Civic Location Type field.
    pub civic_location_type: Ieee80211CivicLocationType,
    /// Location Service Interval Units field.
    pub location_service_interval_units: Ieee80211LocationServiceIntervalUnits,
    /// Location Service Interval field.
    pub location_service_interval: u16,
    /// Optional Subelements field.
    pub subelements: Vec<Ieee80211MeasurementSubelement>,
}

impl Ieee80211LocationCivicMeasurementRequest {
    pub fn new(
        location_subject: Ieee80211LocationSubject,
        civic_location_type: Ieee80211CivicLocationType,
        location_service_interval_units: Ieee80211LocationServiceIntervalUnits,
        location_service_interval: u16,
    ) -> Self {
        Self {
            location_subject,
            civic_location_type,
            location_service_interval_units,
            location_service_interval,
            subelements: Vec::new(),
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211LocationCivicMeasurementRequest
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        if buf.len() < 5 {
            return Err(format!(
                "Invalid Location Civic Measurement Request field, expecting \
                 at least 5 octets, got {buf:?}"
            )
            .into());
        }
        Ok(Self {
            location_subject: buf[0].into(),
            civic_location_type: buf[1].into(),
            location_service_interval_units: buf[2].into(),
            location_service_interval: u16::from_le_bytes([buf[3], buf[4]]),
            subelements: parse_subelements(&buf[5..])?,
        })
    }
}

impl Emitable for Ieee80211LocationCivicMeasurementRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.location_subject.into());
        append_u8(out, self.civic_location_type.into());
        append_u8(out, self.location_service_interval_units.into());
        out.extend_from_slice(&self.location_service_interval.to_le_bytes());
        emit_subelements(&self.subelements, out)
    }
}

/// Measurement Request field of a Measurement Request element.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211MeasurementRequestField {
    Lci(Ieee80211LciMeasurementRequest),
    LocationCivic(Ieee80211LocationCivicMeasurementRequest),
    /// Request field of another measurement type, kept as received.
    Other(Vec<u8>),
}

/// Measurement Request element (IEEE 802.11-2024 9.4.2.19).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ElementMeasurementRequest {
    /// Measurement Token field.
    pub measurement_token: u8,
    /// Measurement Request Mode field.
    pub request_mode: Ieee80211MeasurementRequestMode,
    /// Measurement Type field.
    pub measurement_type: Ieee80211MeasurementType,
    /// Measurement Request field.
    pub request: Ieee80211MeasurementRequestField,
}

impl Ieee80211ElementMeasurementRequest {
    pub fn new(
        measurement_token: u8,
        request_mode: Ieee80211MeasurementRequestMode,
        measurement_type: Ieee80211MeasurementType,
        request: Ieee80211MeasurementRequestField,
    ) -> Self {
        Self {
            measurement_token,
            request_mode,
            measurement_type,
            request,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ElementMeasurementRequest
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        if buf.len() < 3 {
            return Err(format!(
                "Invalid Measurement Request element, expecting at least 3 \
                 octets, got {buf:?}"
            )
            .into());
        }
        let request_mode =
            Ieee80211MeasurementRequestMode::from_bits_retain(buf[1]);
        let measurement_type = Ieee80211MeasurementType::from(buf[2]);
        let rest = &buf[3..];
        let request = if request_mode
            .contains(Ieee80211MeasurementRequestMode::Enable)
            && rest.is_empty()
        {
            Ieee80211MeasurementRequestField::Other(Vec::new())
        } else {
            match measurement_type {
                Ieee80211MeasurementType::Lci => {
                    Ieee80211MeasurementRequestField::Lci(
                        Ieee80211LciMeasurementRequest::parse(rest)?,
                    )
                }
                Ieee80211MeasurementType::LocationCivic => {
                    Ieee80211MeasurementRequestField::LocationCivic(
                        Ieee80211LocationCivicMeasurementRequest::parse(rest)?,
                    )
                }
                _ => Ieee80211MeasurementRequestField::Other(rest.to_vec()),
            }
        };
        Ok(Self {
            measurement_token: buf[0],
            request_mode,
            measurement_type,
            request,
        })
    }
}

impl Emitable for Ieee80211ElementMeasurementRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.measurement_token);
        append_u8(out, self.request_mode.bits());
        append_u8(out, self.measurement_type.into());
        match &self.request {
            Ieee80211MeasurementRequestField::Lci(request) => {
                request.emit_nested(out)
            }
            Ieee80211MeasurementRequestField::LocationCivic(request) => {
                request.emit_nested(out)
            }
            Ieee80211MeasurementRequestField::Other(data) => {
                out.extend_from_slice(data);
                Ok(())
            }
        }
    }
}

/// Measurement Report field of an LCI report (IEEE 802.11-2024
/// `Figure 9-312`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211LciMeasurementReport {
    /// The 16-octet LCI field of the LCI subelement, `None` when the LCI
    /// is unknown (zero-length LCI subelement).
    pub lci: Option<[u8; 16]>,
    /// Optional Subelements field.
    pub subelements: Vec<Ieee80211MeasurementSubelement>,
}

impl Ieee80211LciMeasurementReport {
    pub fn new(
        lci: Option<[u8; 16]>,
        subelements: Vec<Ieee80211MeasurementSubelement>,
    ) -> Self {
        Self { lci, subelements }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211LciMeasurementReport {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let mut subelements = parse_subelements(buf.as_ref())?;
        let first = subelements.first().ok_or_else(|| {
            DecodeError::from(
                "Invalid LCI Measurement Report field: missing LCI subelement",
            )
        })?;
        if first.id != 0 {
            return Err(DecodeError::from(format!(
                "Invalid LCI Measurement Report field: subelement {} instead \
                 of the LCI subelement 0",
                first.id
            )));
        }
        let data = first.data.clone();
        subelements.remove(0);
        let lci = match data.len() {
            0 => None,
            16 => Some(data.as_slice().try_into().unwrap()),
            len => {
                return Err(DecodeError::from(format!(
                    "Invalid LCI subelement length {len}: expecting 0 or 16"
                )));
            }
        };
        Ok(Self { lci, subelements })
    }
}

impl Emitable for Ieee80211LciMeasurementReport {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match &self.lci {
            Some(lci) => emit_subelement(0, lci, out)?,
            None => emit_subelement(0, &[], out)?,
        }
        emit_subelements(&self.subelements, out)
    }
}

/// Measurement Report field of a Location Civic report (IEEE 802.11-2024
/// `Figure 9-332`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211LocationCivicMeasurementReport {
    /// Civic Location Type field.
    pub civic_location_type: Ieee80211CivicLocationType,
    /// Remaining report octets after the Civic Location Type field.
    pub data: Vec<u8>,
}

impl Ieee80211LocationCivicMeasurementReport {
    pub fn new(
        civic_location_type: Ieee80211CivicLocationType,
        data: Vec<u8>,
    ) -> Self {
        Self {
            civic_location_type,
            data,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211LocationCivicMeasurementReport
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&civic_location_type, rest) =
            buf.split_first().ok_or_else(|| {
                DecodeError::from(
                    "Invalid Location Civic Measurement Report field: missing \
                     Civic Location Type field",
                )
            })?;
        Ok(Self {
            civic_location_type: civic_location_type.into(),
            data: rest.to_vec(),
        })
    }
}

impl Emitable for Ieee80211LocationCivicMeasurementReport {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.civic_location_type.into());
        out.extend_from_slice(&self.data);
        Ok(())
    }
}

/// Measurement Report field of a Measurement Report element.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211MeasurementReportField {
    Lci(Ieee80211LciMeasurementReport),
    LocationCivic(Ieee80211LocationCivicMeasurementReport),
    /// Report field of another measurement type, kept as received.
    Other(Vec<u8>),
}

/// Measurement Report element (IEEE 802.11-2024 9.4.2.20).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ElementMeasurementReport {
    /// Measurement Token field.
    pub measurement_token: u8,
    /// Measurement Report Mode field.
    pub report_mode: Ieee80211MeasurementReportMode,
    /// Measurement Type field.
    pub measurement_type: Ieee80211MeasurementType,
    /// Measurement Report field.
    pub report: Ieee80211MeasurementReportField,
}

impl Ieee80211ElementMeasurementReport {
    pub fn new(
        measurement_token: u8,
        report_mode: Ieee80211MeasurementReportMode,
        measurement_type: Ieee80211MeasurementType,
        report: Ieee80211MeasurementReportField,
    ) -> Self {
        Self {
            measurement_token,
            report_mode,
            measurement_type,
            report,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211ElementMeasurementReport
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        if buf.len() < 3 {
            return Err(format!(
                "Invalid Measurement Report element, expecting at least 3 \
                 octets, got {buf:?}"
            )
            .into());
        }
        let report_mode =
            Ieee80211MeasurementReportMode::from_bits_retain(buf[1]);
        let measurement_type = Ieee80211MeasurementType::from(buf[2]);
        let rest = &buf[3..];
        let report = if report_mode.bits() & 0b111 != 0 {
            Ieee80211MeasurementReportField::Other(rest.to_vec())
        } else {
            match measurement_type {
                Ieee80211MeasurementType::Lci => {
                    Ieee80211MeasurementReportField::Lci(
                        Ieee80211LciMeasurementReport::parse(rest)?,
                    )
                }
                Ieee80211MeasurementType::LocationCivic => {
                    Ieee80211MeasurementReportField::LocationCivic(
                        Ieee80211LocationCivicMeasurementReport::parse(rest)?,
                    )
                }
                _ => Ieee80211MeasurementReportField::Other(rest.to_vec()),
            }
        };
        Ok(Self {
            measurement_token: buf[0],
            report_mode,
            measurement_type,
            report,
        })
    }
}

impl Emitable for Ieee80211ElementMeasurementReport {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.measurement_token);
        append_u8(out, self.report_mode.bits());
        append_u8(out, self.measurement_type.into());
        match &self.report {
            Ieee80211MeasurementReportField::Lci(report) => {
                report.emit_nested(out)
            }
            Ieee80211MeasurementReportField::LocationCivic(report) => {
                report.emit_nested(out)
            }
            Ieee80211MeasurementReportField::Other(data) => {
                out.extend_from_slice(data);
                Ok(())
            }
        }
    }
}
