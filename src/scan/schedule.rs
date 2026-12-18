// SPDX-License-Identifier: MIT

use std::ops::Deref;

use netlink_packet_core::{
    append_bytes, append_i32, append_u32, parse_i32, parse_u32, DecodeError,
    DefaultNla, EmitWriter, EncodeError, ErrorContext, Nla, NlaBuffer,
    NlasIterator, Parseable, NLA_F_NESTED,
};

use crate::{mac::ETH_ALEN, Nl80211Ssid};

const NL80211_SCHED_SCAN_MATCH_ATTR_SSID: u16 = 1;
const NL80211_SCHED_SCAN_MATCH_ATTR_RSSI: u16 = 2;
// Linux kernel 6.11 has no code parsing these two values, only documented
//  const NL80211_SCHED_SCAN_MATCH_ATTR_RELATIVE_RSSI: u16 = 3;
//  const NL80211_SCHED_SCAN_MATCH_ATTR_RSSI_ADJUST: u16 = 4;
const NL80211_SCHED_SCAN_MATCH_ATTR_BSSID: u16 = 5;
// Linux kernel has this one marked as obsolete
// const NL80211_SCHED_SCAN_MATCH_PER_BAND_RSSI: u16 = 6;

/// One match set of `NL80211_ATTR_SCHED_SCAN_MATCH`: a nested attribute
/// holding a group of match attributes.
///
/// The kernel ignores the type of each match set attribute, and so does
/// the parser. Emission numbers match sets from 1, with `NLA_F_NESTED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nl80211SchedScanMatch(pub Vec<Nl80211SchedScanMatchAttr>);

// A two-layer nested NLA: a list of attributes wrapped in a nested attribute
// whose type is the entry number. The kernel ignores that number when
// parsing `NL80211_ATTR_SCHED_SCAN_MATCH`/`NL80211_ATTR_SCHED_SCAN_PLANS`.
// Senders number match sets differently: the kernel (net-detect in
// `NL80211_CMD_GET_WOWLAN`) and iw from 0, wpa_supplicant from 1 (0 is its
// RSSI-only default match set). All of them number scan plans from 1.
pub(crate) struct NestedIndexedNla<T> {
    index: u16,
    attrs: Vec<T>,
}

/// An attribute of a nested list, i.e. one element of a match set or of a
/// scan plan.
pub(crate) trait NestedAttr: Nla {}

impl<T: NestedAttr> Nla for NestedIndexedNla<T> {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for attr in &self.attrs {
            attr.emit_nested(out)?;
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        NLA_F_NESTED | self.index
    }
}

pub(crate) struct NestedIndexedNlaList<T>(Vec<NestedIndexedNla<T>>);

impl<T> Deref for NestedIndexedNlaList<T> {
    type Target = Vec<NestedIndexedNla<T>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Clone> NestedIndexedNlaList<T> {
    pub(crate) fn new<'a>(entries: impl Iterator<Item = &'a [T]>) -> Self
    where
        T: 'a,
    {
        Self(
            entries
                .enumerate()
                .map(|(i, attrs)| NestedIndexedNla {
                    index: i as u16 + 1,
                    attrs: attrs.to_vec(),
                })
                .collect(),
        )
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211SchedScanMatch {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let err = "Invalid NLA for NL80211_SCHED_SCAN_MATCH";
        let mut attrs = Vec::new();
        for nla in NlasIterator::new(buf.value()).context(err)? {
            attrs.push(Nl80211SchedScanMatchAttr::parse(&nla).context(err)?);
        }
        Ok(Self(attrs))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Nl80211SchedScanMatchAttr {
    /// SSID to be used for matching. Cannot be used with
    /// [Nl80211SchedScanMatchAttr::Bssid].
    Ssid(Nl80211Ssid),
    /// RSSI threshold (in dBm) for reporting a BSS in scan results. Filtering
    /// is turned off if not specified. Note that if this attribute is in a
    /// match set of its own, then it is treated as the default value for all
    /// matchsets with an SSID, rather than being a matchset of its own without
    /// an RSSI filter. This is due to problems with how this API was
    /// implemented in the past. Also, due to the same problem, the only way to
    /// create a matchset with only an RSSI filter (with this attribute) is if
    /// there's only a single matchset with the RSSI attribute.
    Rssi(i32),
    /// BSSID to be used for matching. Cannot use with
    /// [Nl80211SchedScanMatchAttr::Ssid].
    Bssid([u8; ETH_ALEN]),
    Other(DefaultNla),
}

impl Nla for Nl80211SchedScanMatchAttr {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Ssid(v) => append_bytes(out, v.as_bytes()),
            Self::Bssid(v) => append_bytes(out, v),
            Self::Rssi(d) => append_i32(out, *d),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Ssid(_) => NL80211_SCHED_SCAN_MATCH_ATTR_SSID,
            Self::Bssid(_) => NL80211_SCHED_SCAN_MATCH_ATTR_BSSID,
            Self::Rssi(_) => NL80211_SCHED_SCAN_MATCH_ATTR_RSSI,
            Self::Other(attr) => attr.kind(),
        }
    }
}

impl NestedAttr for Nl80211SchedScanMatchAttr {}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211SchedScanMatchAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_SCHED_SCAN_MATCH_ATTR_SSID => {
                Self::Ssid(Nl80211Ssid::from(payload))
            }
            NL80211_SCHED_SCAN_MATCH_ATTR_RSSI => {
                let err_msg = format!(
                    "Invalid NL80211_SCHED_SCAN_MATCH_ATTR_RSSI value \
                     {payload:?}"
                );
                Self::Rssi(parse_i32(payload).context(err_msg)?)
            }
            NL80211_SCHED_SCAN_MATCH_ATTR_BSSID => {
                if payload.len() < ETH_ALEN {
                    return Err(format!(
                        "Invalid NL80211_SCHED_SCAN_MATCH_ATTR_BSSID \
                         {payload:?}"
                    )
                    .into());
                }
                let mut bssid = [0u8; ETH_ALEN];
                bssid.copy_from_slice(&payload[..ETH_ALEN]);
                Self::Bssid(bssid)
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

const NL80211_SCHED_SCAN_PLAN_INTERVAL: u16 = 1;
const NL80211_SCHED_SCAN_PLAN_ITERATIONS: u16 = 2;

/// One scan plan of `NL80211_ATTR_SCHED_SCAN_PLANS`: a nested attribute
/// holding a group of plan attributes.
///
/// The kernel ignores the type of each scan plan attribute, and so does
/// the parser. Emission numbers scan plans from 1, with `NLA_F_NESTED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nl80211SchedScanPlan(pub Vec<Nl80211SchedScanPlanAttr>);

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211SchedScanPlan {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let err = "Invalid NLA for NL80211_SCHED_SCAN_PLANS";
        let mut attrs = Vec::new();
        for nla in NlasIterator::new(buf.value()).context(err)? {
            attrs.push(Nl80211SchedScanPlanAttr::parse(&nla).context(err)?);
        }
        Ok(Self(attrs))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Nl80211SchedScanPlanAttr {
    /// Interval between scan iterations in seconds.
    Interval(u32),
    /// Number of scan iterations in this scan plan. The last scan plan
    /// must not specify this attribute because it will run infinitely. A value
    /// of zero is invalid as it will make the scan plan meaningless.
    Iterations(u32),
    Other(DefaultNla),
}

impl Nla for Nl80211SchedScanPlanAttr {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Interval(d) | Self::Iterations(d) => append_u32(out, *d),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Interval(_) => NL80211_SCHED_SCAN_PLAN_INTERVAL,
            Self::Iterations(_) => NL80211_SCHED_SCAN_PLAN_ITERATIONS,
            Self::Other(attr) => attr.kind(),
        }
    }
}

impl NestedAttr for Nl80211SchedScanPlanAttr {}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211SchedScanPlanAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_SCHED_SCAN_PLAN_INTERVAL => {
                let err_msg = format!(
                    "Invalid NL80211_SCHED_SCAN_PLAN_INTERVAL value \
                     {payload:?}"
                );
                Self::Interval(parse_u32(payload).context(err_msg)?)
            }
            NL80211_SCHED_SCAN_PLAN_ITERATIONS => {
                let err_msg = format!(
                    "Invalid NL80211_SCHED_SCAN_PLAN_ITERATIONS value \
                     {payload:?}"
                );
                Self::Iterations(parse_u32(payload).context(err_msg)?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}
