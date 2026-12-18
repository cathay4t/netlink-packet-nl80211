// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_bytes, parse_u32, DecodeError, DefaultNla, EmitWriter, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::{bytes::append_u32, Nl80211Iftype, Nl80211Iftypes};

const NL80211_IFACE_COMB_LIMITS: u16 = 1;
const NL80211_IFACE_COMB_MAXNUM: u16 = 2;
const NL80211_IFACE_COMB_STA_AP_BI_MATCH: u16 = 3;
const NL80211_IFACE_COMB_NUM_CHANNELS: u16 = 4;
const NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS: u16 = 5;
const NL80211_IFACE_COMB_RADAR_DETECT_REGIONS: u16 = 6;
const NL80211_IFACE_COMB_BI_MIN_GCD: u16 = 7;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211IfaceComb {
    /// One-based netlink attribute kind for this array entry.
    pub index: u16,
    pub attributes: Vec<Nl80211IfaceCombAttr>,
}

impl Nl80211IfaceComb {
    pub fn new(index: u16, attributes: Vec<Nl80211IfaceCombAttr>) -> Self {
        Self { index, attributes }
    }
}

impl Nla for Nl80211IfaceComb {
    fn kind(&self) -> u16 {
        self.index
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211IfaceComb {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let index = buf.kind_bare();
        Ok(Self {
            index,
            attributes: Vec::<Nl80211IfaceCombAttr>::parse(buf).with_context(
                || format!("Invalid interface combination {index}"),
            )?,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211IfaceCombAttr {
    Limits(Vec<Nl80211IfaceLimit>),
    Maxnum(u32),
    StaApBiMatch,
    NumChannels(u32),
    RadarDetectWidths(u32),
    RadarDetectRegions(u32),
    BiMinGcd(u32),
    Other(DefaultNla),
}

impl Nla for Nl80211IfaceCombAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Limits(_) => NL80211_IFACE_COMB_LIMITS,
            Self::Maxnum(_) => NL80211_IFACE_COMB_MAXNUM,
            Self::StaApBiMatch => NL80211_IFACE_COMB_STA_AP_BI_MATCH,
            Self::NumChannels(_) => NL80211_IFACE_COMB_NUM_CHANNELS,
            Self::RadarDetectWidths(_) => {
                NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS
            }
            Self::RadarDetectRegions(_) => {
                NL80211_IFACE_COMB_RADAR_DETECT_REGIONS
            }
            Self::BiMinGcd(_) => NL80211_IFACE_COMB_BI_MIN_GCD,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Maxnum(d)
            | Self::NumChannels(d)
            | Self::RadarDetectWidths(d)
            | Self::RadarDetectRegions(d)
            | Self::BiMinGcd(d) => append_u32(out, *d),
            Self::StaApBiMatch => (),
            Self::Limits(v) => v.as_slice().emit_nested(out)?,
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211IfaceCombAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_IFACE_COMB_LIMITS => Self::Limits(
                Vec::<Nl80211IfaceLimit>::parse(buf)
                    .context("Invalid NL80211_IFACE_COMB_LIMITS value")?,
            ),
            NL80211_IFACE_COMB_MAXNUM => {
                Self::Maxnum(parse_u32(payload).context(format!(
                    "Invalid NL80211_IFACE_COMB_MAXNUM {payload:?}"
                ))?)
            }
            NL80211_IFACE_COMB_STA_AP_BI_MATCH => Self::StaApBiMatch,
            NL80211_IFACE_COMB_NUM_CHANNELS => {
                Self::NumChannels(parse_u32(payload).context(format!(
                    "Invalid NL80211_IFACE_COMB_NUM_CHANNELS {payload:?}"
                ))?)
            }
            NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS => {
                Self::RadarDetectWidths(parse_u32(payload).context(format!(
                    "Invalid NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS \
                     {payload:?}"
                ))?)
            }
            NL80211_IFACE_COMB_RADAR_DETECT_REGIONS => {
                Self::RadarDetectRegions(parse_u32(payload).context(
                    format!(
                        "Invalid NL80211_IFACE_COMB_RADAR_DETECT_REGIONS \
                         {payload:?}"
                    ),
                )?)
            }
            NL80211_IFACE_COMB_BI_MIN_GCD => {
                Self::BiMinGcd(parse_u32(payload).context(format!(
                    "Invalid NL80211_IFACE_COMB_BI_MIN_GCD {payload:?}"
                ))?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211IfaceLimit {
    /// One-based netlink attribute kind for this array entry.
    pub index: u16,
    pub attributes: Vec<Nl80211IfaceLimitAttr>,
}

impl Nl80211IfaceLimit {
    pub fn new(index: u16, attributes: Vec<Nl80211IfaceLimitAttr>) -> Self {
        Self { index, attributes }
    }
}

impl Nla for Nl80211IfaceLimit {
    fn kind(&self) -> u16 {
        self.index
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211IfaceLimit {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let index = buf.kind_bare();
        Ok(Self {
            index,
            attributes: Vec::<Nl80211IfaceLimitAttr>::parse(buf).with_context(
                || format!("Invalid interface combination limit {index}"),
            )?,
        })
    }
}

const NL80211_IFACE_LIMIT_MAX: u16 = 1;
const NL80211_IFACE_LIMIT_TYPES: u16 = 2;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211IfaceLimitAttr {
    Max(u32),
    Iftypes(Vec<Nl80211Iftype>),
    Other(DefaultNla),
}

impl Nla for Nl80211IfaceLimitAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Max(_) => NL80211_IFACE_LIMIT_MAX,
            Self::Iftypes(_) => NL80211_IFACE_LIMIT_TYPES,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Max(d) => append_u32(out, *d),
            Self::Iftypes(v) => {
                Nl80211Iftypes::from(v).as_slice().emit_nested(out)?
            }
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211IfaceLimitAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_IFACE_LIMIT_MAX => Self::Max(parse_u32(payload).context(
                format!("Invalid NL80211_IFACE_LIMIT_MAX {payload:?}"),
            )?),
            NL80211_IFACE_LIMIT_TYPES => Self::Iftypes(
                Nl80211Iftypes::parse(payload, "NL80211_IFACE_LIMIT_TYPES")?.0,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}
