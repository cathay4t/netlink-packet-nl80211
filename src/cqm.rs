// SPDX-License-Identifier: MIT

// Most documentation comments are copied and modified from linux kernel
// include/uapi/linux/nl80211.h which is holding these license disclaimer:
/*
 * 802.11 netlink interface public header
 *
 * Copyright 2006-2010 Johannes Berg <johannes@sipsolutions.net>
 * Copyright 2008 Michael Wu <flamingice@sourmilk.net>
 * Copyright 2008 Luis Carlos Cobo <luisca@cozybit.com>
 * Copyright 2008 Michael Buesch <m@bues.ch>
 * Copyright 2008, 2009 Luis R. Rodriguez <lrodriguez@atheros.com>
 * Copyright 2008 Jouni Malinen <jouni.malinen@atheros.com>
 * Copyright 2008 Colin McCabe <colin@cozybit.com>
 * Copyright 2015-2017 Intel Deutschland GmbH
 * Copyright (C) 2018-2024 Intel Corporation
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */

use netlink_packet_core::{
    append_i32, append_u32, parse_i32, parse_u32, DecodeError, DefaultNla,
    EmitWriter, EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

// NL80211_ATTR_CQM nested sub-attribute ids (enum nl80211_attr_cqm).
const NL80211_ATTR_CQM_RSSI_THOLD: u16 = 1;
const NL80211_ATTR_CQM_RSSI_HYST: u16 = 2;
const NL80211_ATTR_CQM_RSSI_THRESHOLD_EVENT: u16 = 3;
// const NL80211_ATTR_CQM_PKT_LOSS_EVENT: u16 = 4;
// const NL80211_ATTR_CQM_TXE_RATE: u16 = 5;
// const NL80211_ATTR_CQM_TXE_PKTS: u16 = 6;
// const NL80211_ATTR_CQM_TXE_INTVL: u16 = 7;
// const NL80211_ATTR_CQM_BEACON_LOSS_EVENT: u16 = 8;
const NL80211_ATTR_CQM_RSSI_LEVEL: u16 = 9;

/// RSSI threshold crossing direction of a `NL80211_CMD_NOTIFY_CQM` event
/// (enum nl80211_cqm_rssi_threshold_event).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Nl80211CqmRssiThresholdEvent {
    /// The RSSI level is lower than the configured threshold.
    Low,
    /// The RSSI is higher than the configured threshold.
    High,
    /// Unknown / future kernel event value.
    Other(u32),
}

impl From<u32> for Nl80211CqmRssiThresholdEvent {
    fn from(v: u32) -> Self {
        match v {
            0 => Self::Low,
            1 => Self::High,
            other => Self::Other(other),
        }
    }
}

impl From<Nl80211CqmRssiThresholdEvent> for u32 {
    fn from(v: Nl80211CqmRssiThresholdEvent) -> Self {
        match v {
            Nl80211CqmRssiThresholdEvent::Low => 0,
            Nl80211CqmRssiThresholdEvent::High => 1,
            Nl80211CqmRssiThresholdEvent::Other(v) => v,
        }
    }
}

/// Sub-attribute of the nested `NL80211_ATTR_CQM` attribute
/// (`NL80211_CMD_SET_CQM` / `NL80211_CMD_NOTIFY_CQM`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211CqmAttr {
    /// `NL80211_ATTR_CQM_RSSI_THOLD`: RSSI threshold in dBm. The kernel
    /// reports a `NL80211_CMD_NOTIFY_CQM` event when the measured RSSI
    /// crosses it. Zero disables RSSI monitoring.
    RssiThold(i32),
    /// RSSI thresholds in ascending dBm order for devices supporting
    /// `NL80211_EXT_FEATURE_CQM_RSSI_LIST`. An empty list disables monitoring.
    /// A single threshold decodes as [`Self::RssiThold`].
    RssiTholdList(Vec<i32>),
    /// `NL80211_ATTR_CQM_RSSI_HYST`: RSSI hysteresis in dBm, the kernel
    /// re-arms the opposite event only after the signal moved past the
    /// threshold by this amount.
    RssiHyst(u32),
    /// `NL80211_ATTR_CQM_RSSI_THRESHOLD_EVENT`: which threshold was
    /// crossed in a `NL80211_CMD_NOTIFY_CQM` event.
    RssiThresholdEvent(Nl80211CqmRssiThresholdEvent),
    /// `NL80211_ATTR_CQM_RSSI_LEVEL`: the RSSI value in dBm that
    /// triggered a `NL80211_CMD_NOTIFY_CQM` event.
    RssiLevel(i32),
    /// Unknown / unmodelled sub-attribute.
    Other(DefaultNla),
}

impl Nla for Nl80211CqmAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::RssiThold(_) | Self::RssiTholdList(_) => {
                NL80211_ATTR_CQM_RSSI_THOLD
            }
            Self::RssiHyst(_) => NL80211_ATTR_CQM_RSSI_HYST,
            Self::RssiThresholdEvent(_) => {
                NL80211_ATTR_CQM_RSSI_THRESHOLD_EVENT
            }
            Self::RssiLevel(_) => NL80211_ATTR_CQM_RSSI_LEVEL,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::RssiThold(d) => append_i32(out, *d),
            Self::RssiTholdList(thresholds) => {
                for threshold in thresholds {
                    append_i32(out, *threshold);
                }
            }
            Self::RssiHyst(d) => append_u32(out, *d),
            Self::RssiThresholdEvent(d) => append_u32(out, u32::from(*d)),
            Self::RssiLevel(d) => append_i32(out, *d),
            Self::Other(v) => v.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211CqmAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_ATTR_CQM_RSSI_THOLD if payload.len() == 4 => {
                Self::RssiThold(
                    parse_i32(payload)
                        .context("Invalid NL80211_ATTR_CQM_RSSI_THOLD value")?,
                )
            }
            NL80211_ATTR_CQM_RSSI_THOLD => Self::RssiTholdList(
                payload
                    .chunks(4)
                    .map(parse_i32)
                    .collect::<Result<_, _>>()
                    .context("Invalid NL80211_ATTR_CQM_RSSI_THOLD list")?,
            ),
            NL80211_ATTR_CQM_RSSI_HYST => Self::RssiHyst(
                parse_u32(payload)
                    .context("Invalid NL80211_ATTR_CQM_RSSI_HYST value")?,
            ),
            NL80211_ATTR_CQM_RSSI_THRESHOLD_EVENT => Self::RssiThresholdEvent(
                parse_u32(payload)
                    .context(
                        "Invalid NL80211_ATTR_CQM_RSSI_THRESHOLD_EVENT value",
                    )?
                    .into(),
            ),
            NL80211_ATTR_CQM_RSSI_LEVEL => Self::RssiLevel(
                parse_i32(payload)
                    .context("Invalid NL80211_ATTR_CQM_RSSI_LEVEL value")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}
