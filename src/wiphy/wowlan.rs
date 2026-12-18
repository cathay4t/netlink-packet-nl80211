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

use std::net::Ipv4Addr;

use netlink_packet_core::{
    parse_u16, parse_u32, DecodeError, DefaultNla, EmitWriter, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable, NLA_TYPE_MASK,
};

use crate::{
    bytes::{append_u16, append_u32, parse_array},
    mac::ETH_ALEN,
    Nl80211Attr,
};

const NL80211_WOWLAN_TRIG_ANY: u16 = 1;
const NL80211_WOWLAN_TRIG_DISCONNECT: u16 = 2;
const NL80211_WOWLAN_TRIG_MAGIC_PKT: u16 = 3;
const NL80211_WOWLAN_TRIG_PKT_PATTERN: u16 = 4;
const NL80211_WOWLAN_TRIG_GTK_REKEY_SUPPORTED: u16 = 5;
const NL80211_WOWLAN_TRIG_GTK_REKEY_FAILURE: u16 = 6;
const NL80211_WOWLAN_TRIG_EAP_IDENT_REQUEST: u16 = 7;
const NL80211_WOWLAN_TRIG_4WAY_HANDSHAKE: u16 = 8;
const NL80211_WOWLAN_TRIG_RFKILL_RELEASE: u16 = 9;
const NL80211_WOWLAN_TRIG_WAKEUP_PKT_80211: u16 = 10;
const NL80211_WOWLAN_TRIG_WAKEUP_PKT_80211_LEN: u16 = 11;
const NL80211_WOWLAN_TRIG_WAKEUP_PKT_8023: u16 = 12;
const NL80211_WOWLAN_TRIG_WAKEUP_PKT_8023_LEN: u16 = 13;
const NL80211_WOWLAN_TRIG_TCP_CONNECTION: u16 = 14;
const NL80211_WOWLAN_TRIG_WAKEUP_TCP_MATCH: u16 = 15;
const NL80211_WOWLAN_TRIG_WAKEUP_TCP_CONNLOST: u16 = 16;
const NL80211_WOWLAN_TRIG_WAKEUP_TCP_NOMORETOKENS: u16 = 17;
const NL80211_WOWLAN_TRIG_NET_DETECT: u16 = 18;
const NL80211_WOWLAN_TRIG_NET_DETECT_RESULTS: u16 = 19;
const NL80211_WOWLAN_TRIG_UNPROTECTED_DEAUTH_DISASSOC: u16 = 20;

/// WoWLAN trigger of `NL80211_ATTR_WOWLAN_TRIGGERS`.
///
/// `NL80211_CMD_SET_WOWLAN` requests carry the triggers to arm and
/// `NL80211_CMD_GET_WOWLAN` replies the armed ones. After a wakeup, the
/// `NL80211_CMD_SET_WOWLAN` notification of the kernel carries the triggers
/// which caused it.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211WowlanTrigger {
    /// Wake up on any activity, do not really put the chip into a special
    /// state -- works best with chips that have support for low-power
    /// operation already.
    /// Note that this mode is incompatible with all of the others, if
    /// any others are even supported by the device.
    Any,
    /// Wake up on disconnect, the way disconnect is detected is
    /// implementation-specific.
    Disconnect,
    /// Wake up on magic packet (6x 0xff, followed by 16 repetitions of MAC
    /// addr, anywhere in payload).
    MagicPkt,
    /// Wake up on any of the packet patterns. The matching is done on the
    /// MSDU, i.e. as though the packet was an 802.3 packet, so the pattern
    /// matching is done after the packet is converted to the MSDU.
    PktPattern(Vec<Nl80211PacketPattern>),
    /// For wakeup reporting only, the 0-based index of the packet pattern
    /// which caused the wakeup, in the patterns passed to the kernel when
    /// configuring.
    PktPatternIndex(u32),
    /// Wake up on GTK rekey failure (if done by the device).
    GtkRekeyFailure,
    /// Wake up on EAP Identity Request packet.
    EapIdentRequest,
    /// Wake up on 4-way handshake.
    FourWayHandshake,
    /// Wake up when rfkill is released (on devices that have rfkill in the
    /// device).
    RfkillRelease,
    /// For wakeup reporting only, the 802.11 frame which caused the wakeup,
    /// e.g. a deauthentication frame. The frame may be truncated,
    /// [Nl80211WowlanTrigger::WakeupPkt80211Len] holds its original length.
    WakeupPkt80211(Vec<u8>),
    /// For wakeup reporting only, the original length of the frame of
    /// [Nl80211WowlanTrigger::WakeupPkt80211], longer than it if the frame
    /// was truncated.
    WakeupPkt80211Len(u32),
    /// For wakeup reporting only, the 802.3 frame which caused the wakeup,
    /// e.g. a magic packet. The frame may be truncated,
    /// [Nl80211WowlanTrigger::WakeupPkt8023Len] holds its original length.
    WakeupPkt8023(Vec<u8>),
    /// For wakeup reporting only, the original length of the frame of
    /// [Nl80211WowlanTrigger::WakeupPkt8023], longer than it if the frame was
    /// truncated.
    WakeupPkt8023Len(u32),
    /// Wake up by a TCP connection, holding the parameters for establishing
    /// it and keeping it alive.
    ///
    /// When suspending, the device establishes the TCP connection to the
    /// given service and periodically sends data packets to it as keepalive.
    /// The system wakes up when a packet received on the connection matches
    /// the wake payload and its mask, or when the connection breaks or cannot
    /// be established.
    TcpConnection(Vec<Nl80211WowlanTcpAttr>),
    /// For wakeup reporting only, the wakeup packet was received on the TCP
    /// connection.
    WakeupTcpMatch,
    /// For wakeup reporting only, the TCP connection was lost or failed to be
    /// established.
    WakeupTcpConnLost,
    /// For wakeup reporting only, the TCP connection ran out of tokens to use
    /// for data to send to the service.
    WakeupTcpNoMoreTokens,
    /// Wake up when a configured network is detected. Holds the same
    /// attributes as `NL80211_CMD_START_SCHED_SCAN`, specifying how the scan
    /// is performed (e.g. the interval, the channels to scan and the initial
    /// delay) as well as the scan results which trigger a wakeup (i.e. the
    /// match sets).
    NetDetect(Vec<Nl80211Attr>),
    /// For wakeup reporting only, the networks whose detection caused the
    /// wakeup. Empty when this information is not available, more than one
    /// element means that more than one match occurred.
    NetDetectResults(Vec<Nl80211WowlanNetDetectMatch>),
    /// For wakeup reporting only, the wakeup was caused by an unprotected
    /// deauthentication or disassociation frame while management frame
    /// protection is in use.
    UnprotectedDeauthDisassoc,
    Other(DefaultNla),
}

impl Nla for Nl80211WowlanTrigger {
    fn kind(&self) -> u16 {
        match self {
            Self::Any => NL80211_WOWLAN_TRIG_ANY,
            Self::Disconnect => NL80211_WOWLAN_TRIG_DISCONNECT,
            Self::MagicPkt => NL80211_WOWLAN_TRIG_MAGIC_PKT,
            Self::PktPattern(_) | Self::PktPatternIndex(_) => {
                NL80211_WOWLAN_TRIG_PKT_PATTERN
            }
            Self::GtkRekeyFailure => NL80211_WOWLAN_TRIG_GTK_REKEY_FAILURE,
            Self::EapIdentRequest => NL80211_WOWLAN_TRIG_EAP_IDENT_REQUEST,
            Self::FourWayHandshake => NL80211_WOWLAN_TRIG_4WAY_HANDSHAKE,
            Self::RfkillRelease => NL80211_WOWLAN_TRIG_RFKILL_RELEASE,
            Self::WakeupPkt80211(_) => NL80211_WOWLAN_TRIG_WAKEUP_PKT_80211,
            Self::WakeupPkt80211Len(_) => {
                NL80211_WOWLAN_TRIG_WAKEUP_PKT_80211_LEN
            }
            Self::WakeupPkt8023(_) => NL80211_WOWLAN_TRIG_WAKEUP_PKT_8023,
            Self::WakeupPkt8023Len(_) => {
                NL80211_WOWLAN_TRIG_WAKEUP_PKT_8023_LEN
            }
            Self::TcpConnection(_) => NL80211_WOWLAN_TRIG_TCP_CONNECTION,
            Self::WakeupTcpMatch => NL80211_WOWLAN_TRIG_WAKEUP_TCP_MATCH,
            Self::WakeupTcpConnLost => NL80211_WOWLAN_TRIG_WAKEUP_TCP_CONNLOST,
            Self::WakeupTcpNoMoreTokens => {
                NL80211_WOWLAN_TRIG_WAKEUP_TCP_NOMORETOKENS
            }
            Self::NetDetect(_) => NL80211_WOWLAN_TRIG_NET_DETECT,
            Self::NetDetectResults(_) => NL80211_WOWLAN_TRIG_NET_DETECT_RESULTS,
            Self::UnprotectedDeauthDisassoc => {
                NL80211_WOWLAN_TRIG_UNPROTECTED_DEAUTH_DISASSOC
            }
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Any
            | Self::Disconnect
            | Self::MagicPkt
            | Self::GtkRekeyFailure
            | Self::EapIdentRequest
            | Self::FourWayHandshake
            | Self::RfkillRelease
            | Self::WakeupTcpMatch
            | Self::WakeupTcpConnLost
            | Self::WakeupTcpNoMoreTokens
            | Self::UnprotectedDeauthDisassoc => Ok(()),
            // Like the kernel, number the patterns from 1.
            Self::PktPattern(v) => {
                emit_indexed(out, v.iter().map(|p| p.0.as_slice()), 1)
            }
            Self::PktPatternIndex(d)
            | Self::WakeupPkt80211Len(d)
            | Self::WakeupPkt8023Len(d) => {
                append_u32(out, *d);
                Ok(())
            }
            Self::WakeupPkt80211(v) | Self::WakeupPkt8023(v) => {
                out.extend_from_slice(v);
                Ok(())
            }
            Self::TcpConnection(v) => v.as_slice().emit_nested(out),
            Self::NetDetect(v) => v.as_slice().emit_nested(out),
            // Like the kernel, number the matches from 0.
            Self::NetDetectResults(v) => {
                emit_indexed(out, v.iter().map(|m| m.0.as_slice()), 0)
            }
            Self::Other(attr) => attr.emit_value(out),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211WowlanTrigger {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_WOWLAN_TRIG_ANY => Self::Any,
            NL80211_WOWLAN_TRIG_DISCONNECT => Self::Disconnect,
            NL80211_WOWLAN_TRIG_MAGIC_PKT => Self::MagicPkt,
            // A wakeup report carries the u32 index of the pattern. Every
            // configured pattern holds a mask and a pattern attribute, so an
            // array of patterns never fits in four octets.
            NL80211_WOWLAN_TRIG_PKT_PATTERN if payload.len() == 4 => {
                Self::PktPatternIndex(
                    parse_u32(payload).context(
                        "invalid NL80211_WOWLAN_TRIG_PKT_PATTERN index",
                    )?,
                )
            }
            NL80211_WOWLAN_TRIG_PKT_PATTERN => Self::PktPattern(
                Vec::parse(buf)
                    .context("invalid NL80211_WOWLAN_TRIG_PKT_PATTERN")?,
            ),
            NL80211_WOWLAN_TRIG_GTK_REKEY_FAILURE => Self::GtkRekeyFailure,
            NL80211_WOWLAN_TRIG_EAP_IDENT_REQUEST => Self::EapIdentRequest,
            NL80211_WOWLAN_TRIG_4WAY_HANDSHAKE => Self::FourWayHandshake,
            NL80211_WOWLAN_TRIG_RFKILL_RELEASE => Self::RfkillRelease,
            NL80211_WOWLAN_TRIG_WAKEUP_PKT_80211 => {
                Self::WakeupPkt80211(payload.to_vec())
            }
            NL80211_WOWLAN_TRIG_WAKEUP_PKT_80211_LEN => {
                Self::WakeupPkt80211Len(parse_u32(payload).context(
                    "invalid NL80211_WOWLAN_TRIG_WAKEUP_PKT_80211_LEN",
                )?)
            }
            NL80211_WOWLAN_TRIG_WAKEUP_PKT_8023 => {
                Self::WakeupPkt8023(payload.to_vec())
            }
            NL80211_WOWLAN_TRIG_WAKEUP_PKT_8023_LEN => {
                Self::WakeupPkt8023Len(parse_u32(payload).context(
                    "invalid NL80211_WOWLAN_TRIG_WAKEUP_PKT_8023_LEN",
                )?)
            }
            NL80211_WOWLAN_TRIG_TCP_CONNECTION => Self::TcpConnection(
                Vec::parse(buf)
                    .context("invalid NL80211_WOWLAN_TRIG_TCP_CONNECTION")?,
            ),
            NL80211_WOWLAN_TRIG_WAKEUP_TCP_MATCH => Self::WakeupTcpMatch,
            NL80211_WOWLAN_TRIG_WAKEUP_TCP_CONNLOST => Self::WakeupTcpConnLost,
            NL80211_WOWLAN_TRIG_WAKEUP_TCP_NOMORETOKENS => {
                Self::WakeupTcpNoMoreTokens
            }
            NL80211_WOWLAN_TRIG_UNPROTECTED_DEAUTH_DISASSOC => {
                Self::UnprotectedDeauthDisassoc
            }
            NL80211_WOWLAN_TRIG_NET_DETECT => Self::NetDetect(
                Vec::parse(buf)
                    .context("invalid NL80211_WOWLAN_TRIG_NET_DETECT")?,
            ),
            NL80211_WOWLAN_TRIG_NET_DETECT_RESULTS => {
                Self::NetDetectResults(Vec::parse(buf).context(
                    "invalid NL80211_WOWLAN_TRIG_NET_DETECT_RESULTS",
                )?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid NL80211_ATTR_WOWLAN_TRIGGERS NLA")?,
            ),
        })
    }
}

// An element of a nested array: a nested attribute numbered by its position
// in the array. Like the kernel, emit it without NLA_F_NESTED.
struct IndexedNla<'a, T> {
    index: u16,
    attrs: &'a [T],
}

impl<T: Nla> Nla for IndexedNla<'_, T> {
    fn kind(&self) -> u16 {
        self.index
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attrs.emit_nested(out)
    }
}

// Emits a nested array, numbering its elements from `first`. The kernel
// ignores these numbers when parsing.
fn emit_indexed<'a, T: Nla + 'a>(
    out: &mut EmitWriter<'_>,
    elements: impl Iterator<Item = &'a [T]>,
    first: u16,
) -> Result<(), EncodeError> {
    for (i, attrs) in elements.enumerate() {
        let index = u16::try_from(i)
            .ok()
            .and_then(|i| i.checked_add(first))
            .filter(|i| *i <= NLA_TYPE_MASK)
            .ok_or_else(|| {
                EncodeError::too_large("too many elements in a nested array")
            })?;
        IndexedNla { index, attrs }.emit_nested(out)?;
    }
    Ok(())
}

const NL80211_PKTPAT_MASK: u16 = 1;
const NL80211_PKTPAT_PATTERN: u16 = 2;
const NL80211_PKTPAT_OFFSET: u16 = 3;

/// Packet pattern of [Nl80211WowlanTrigger::PktPattern].
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct Nl80211PacketPattern(pub Vec<Nl80211PacketPatternAttr>);

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211PacketPattern {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self(Vec::parse(buf).context("invalid packet pattern")?))
    }
}

/// Attribute of a [Nl80211PacketPattern].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211PacketPatternAttr {
    /// Pattern mask, must be long enough to have a bit for each byte in the
    /// pattern. The lowest-order bit corresponds to the first byte of the
    /// pattern, but the bytes of the pattern are in a little-endian-like
    /// format, i.e. the 9th byte of the pattern corresponds to the
    /// lowest-order bit in the second byte of the mask.
    Mask(Vec<u8>),
    /// The pattern, values where the mask has a zero bit are ignored.
    Pattern(Vec<u8>),
    /// Packet offset, pattern is matched after these fixed number of bytes
    /// of received packet.
    Offset(u32),
    Other(DefaultNla),
}

impl Nla for Nl80211PacketPatternAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Mask(_) => NL80211_PKTPAT_MASK,
            Self::Pattern(_) => NL80211_PKTPAT_PATTERN,
            Self::Offset(_) => NL80211_PKTPAT_OFFSET,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Mask(v) | Self::Pattern(v) => out.extend_from_slice(v),
            Self::Offset(d) => append_u32(out, *d),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211PacketPatternAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_PKTPAT_MASK => Self::Mask(payload.to_vec()),
            NL80211_PKTPAT_PATTERN => Self::Pattern(payload.to_vec()),
            NL80211_PKTPAT_OFFSET => Self::Offset(
                parse_u32(payload).context("invalid NL80211_PKTPAT_OFFSET")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid NL80211_PKTPAT NLA (unknown kind)")?,
            ),
        })
    }
}

/// Network detection which caused a wakeup, an element of
/// [Nl80211WowlanTrigger::NetDetectResults].
///
/// Holds an optional [Nl80211Attr::Ssid] and an optional
/// [Nl80211Attr::ScanFrequencies], at least one of them. More than one
/// frequency means that the match occurred on more than one channel.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct Nl80211WowlanNetDetectMatch(pub Vec<Nl80211Attr>);

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211WowlanNetDetectMatch {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self(Vec::parse(buf).context("invalid net-detect match")?))
    }
}

/// Supported WoWLAN trigger
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211WowlanTriggerSupport {
    /// Wake up on any activity, do not really put the chip into a special
    /// state -- works best with chips that have support for low-power
    /// operation already.
    /// Note that this mode is incompatible with all of the others, if
    /// any others are even supported by the device.
    Any,
    /// Wake up on disconnect, the way disconnect is detected is
    /// implementation-specific.
    Disconnect,
    /// Wake up on magic packet (6x 0xff, followed by 16 repetitions of MAC
    /// addr, anywhere in payload).
    MagicPkt,
    /// Wake up on the specified packet patterns.
    /// The matching is done on the MSDU, i.e.  as though the packet was an
    /// 802.3 packet, so the pattern matching is done after the packet is
    /// converted to the MSDU.
    PktPattern(Nl80211PatternSupport),
    /// Not a real trigger, and cannot be used when setting, used only to
    /// indicate that GTK rekeying is supported by the device.
    GtkRekeySupported,
    /// wake up on GTK rekey failure (if done by the device).
    GtkRekeyFailure,
    /// wake up on EAP Identity Request packet.
    EapIdentRequest,
    /// wake up on 4-way handshake.
    FourWayHandshake,
    /// wake up when rfkill is released (on devices that have rfkill in the
    /// device).
    RfkillRelease,
    /// The number of match sets supported by driver for waking up when a
    /// configured network is detected.
    NetDetect(u32),
    /// Wake up by a TCP connection, holding the supported features.
    TcpConnection(Vec<Nl80211WowlanTcpSupport>),
    Other(DefaultNla),
}

impl Nla for Nl80211WowlanTriggerSupport {
    fn kind(&self) -> u16 {
        match self {
            Self::Any => NL80211_WOWLAN_TRIG_ANY,
            Self::Disconnect => NL80211_WOWLAN_TRIG_DISCONNECT,
            Self::MagicPkt => NL80211_WOWLAN_TRIG_MAGIC_PKT,
            Self::GtkRekeySupported => NL80211_WOWLAN_TRIG_GTK_REKEY_SUPPORTED,
            Self::GtkRekeyFailure => NL80211_WOWLAN_TRIG_GTK_REKEY_FAILURE,
            Self::EapIdentRequest => NL80211_WOWLAN_TRIG_EAP_IDENT_REQUEST,
            Self::FourWayHandshake => NL80211_WOWLAN_TRIG_4WAY_HANDSHAKE,
            Self::RfkillRelease => NL80211_WOWLAN_TRIG_RFKILL_RELEASE,
            Self::PktPattern(_) => NL80211_WOWLAN_TRIG_PKT_PATTERN,
            Self::NetDetect(_) => NL80211_WOWLAN_TRIG_NET_DETECT,
            Self::TcpConnection(_) => NL80211_WOWLAN_TRIG_TCP_CONNECTION,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Any
            | Self::Disconnect
            | Self::MagicPkt
            | Self::GtkRekeySupported
            | Self::GtkRekeyFailure
            | Self::EapIdentRequest
            | Self::FourWayHandshake
            | Self::RfkillRelease => Ok(()),
            Self::PktPattern(s) => s.emit_nested(out),
            Self::NetDetect(d) => {
                append_u32(out, *d);
                Ok(())
            }
            Self::TcpConnection(s) => s.as_slice().emit_nested(out),
            Self::Other(attr) => attr.emit_value(out),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211WowlanTriggerSupport {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_WOWLAN_TRIG_ANY => Self::Any,
            NL80211_WOWLAN_TRIG_DISCONNECT => Self::Disconnect,
            NL80211_WOWLAN_TRIG_MAGIC_PKT => Self::MagicPkt,
            NL80211_WOWLAN_TRIG_GTK_REKEY_SUPPORTED => Self::GtkRekeySupported,
            NL80211_WOWLAN_TRIG_GTK_REKEY_FAILURE => Self::GtkRekeyFailure,
            NL80211_WOWLAN_TRIG_EAP_IDENT_REQUEST => Self::EapIdentRequest,
            NL80211_WOWLAN_TRIG_4WAY_HANDSHAKE => Self::FourWayHandshake,
            NL80211_WOWLAN_TRIG_RFKILL_RELEASE => Self::RfkillRelease,
            NL80211_WOWLAN_TRIG_PKT_PATTERN => {
                Self::PktPattern(Nl80211PatternSupport::parse(payload)?)
            }
            NL80211_WOWLAN_TRIG_NET_DETECT => {
                Self::NetDetect(parse_u32(payload).context(format!(
                    "Invalid NL80211_WOWLAN_TRIG_NET_DETECT {payload:?}"
                ))?)
            }
            NL80211_WOWLAN_TRIG_TCP_CONNECTION => Self::TcpConnection(
                Vec::parse(buf)
                    .context("invalid NL80211_WOWLAN_TRIG_TCP_CONNECTION")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf).context(
                "invalid NLA for NL80211_ATTR_WOWLAN_TRIGGERS_SUPPORTED ",
            )?),
        })
    }
}

/// Packet pattern support information (`struct nl80211_pattern_support`) of
/// [Nl80211WowlanTriggerSupport::PktPattern].
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211PatternSupport {
    /// Maximum number of patterns supported.
    pub max_patterns: u32,
    /// Minimum length of each pattern.
    pub min_pattern_len: u32,
    /// Maximum length of each pattern.
    pub max_pattern_len: u32,
    /// Maximum Rx packet offset.
    pub max_pkt_offset: u32,
}

impl Nl80211PatternSupport {
    const LENGTH: usize = 16;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Nl80211PatternSupport {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload: &[u8] = buf.as_ref();
        if payload.len() < Self::LENGTH {
            Err(format!(
                "Invalid NL80211_WOWLAN_TRIG_PKT_PATTERN for support query, \
                 expecting length {} but got {}: {payload:?}",
                Self::LENGTH,
                payload.len()
            )
            .into())
        } else {
            Ok(Self {
                max_patterns: parse_u32(&payload[..4])?,
                min_pattern_len: parse_u32(&payload[4..8])?,
                max_pattern_len: parse_u32(&payload[8..12])?,
                max_pkt_offset: parse_u32(&payload[12..16])?,
            })
        }
    }
}

impl Emitable for Nl80211PatternSupport {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.max_patterns);
        append_u32(out, self.min_pattern_len);
        append_u32(out, self.max_pattern_len);
        append_u32(out, self.max_pkt_offset);
        Ok(())
    }
}

const NL80211_WOWLAN_TCP_SRC_IPV4: u16 = 1;
const NL80211_WOWLAN_TCP_DST_IPV4: u16 = 2;
const NL80211_WOWLAN_TCP_DST_MAC: u16 = 3;
const NL80211_WOWLAN_TCP_SRC_PORT: u16 = 4;
const NL80211_WOWLAN_TCP_DST_PORT: u16 = 5;
const NL80211_WOWLAN_TCP_DATA_PAYLOAD: u16 = 6;
const NL80211_WOWLAN_TCP_DATA_PAYLOAD_SEQ: u16 = 7;
const NL80211_WOWLAN_TCP_DATA_PAYLOAD_TOKEN: u16 = 8;
const NL80211_WOWLAN_TCP_DATA_INTERVAL: u16 = 9;
const NL80211_WOWLAN_TCP_WAKE_PAYLOAD: u16 = 10;
const NL80211_WOWLAN_TCP_WAKE_MASK: u16 = 11;

/// Parameter of the TCP connection of [Nl80211WowlanTrigger::TcpConnection].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211WowlanTcpAttr {
    /// Source IPv4 address.
    SrcIpv4(Ipv4Addr),
    /// Destination IPv4 address.
    DstIpv4(Ipv4Addr),
    /// Destination MAC address, this is given because route lookup when
    /// configured might be invalid by the time we suspend, and doing a route
    /// lookup when suspending is no longer possible as it might require ARP
    /// querying.
    DstMac([u8; ETH_ALEN]),
    /// Source port, optional. If not given, a socket and port will be
    /// allocated.
    SrcPort(u16),
    /// Destination port.
    DstPort(u16),
    /// Data packet payload, at least one octet.
    DataPayload(Vec<u8>),
    /// Sequence number to write into the data packet payload, if desired.
    DataPayloadSeq(Nl80211WowlanTcpDataSeq),
    /// Tokens to write into the data packet payload, if desired.
    DataPayloadToken(Nl80211WowlanTcpDataToken),
    /// Data packet interval in seconds.
    DataInterval(u32),
    /// Wake packet payload.
    WakePayload(Vec<u8>),
    /// Wake packet payload mask. The mask works like
    /// [Nl80211PacketPatternAttr::Mask] but on the TCP payload only.
    WakeMask(Vec<u8>),
    Other(DefaultNla),
}

impl Nla for Nl80211WowlanTcpAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::SrcIpv4(_) => NL80211_WOWLAN_TCP_SRC_IPV4,
            Self::DstIpv4(_) => NL80211_WOWLAN_TCP_DST_IPV4,
            Self::DstMac(_) => NL80211_WOWLAN_TCP_DST_MAC,
            Self::SrcPort(_) => NL80211_WOWLAN_TCP_SRC_PORT,
            Self::DstPort(_) => NL80211_WOWLAN_TCP_DST_PORT,
            Self::DataPayload(_) => NL80211_WOWLAN_TCP_DATA_PAYLOAD,
            Self::DataPayloadSeq(_) => NL80211_WOWLAN_TCP_DATA_PAYLOAD_SEQ,
            Self::DataPayloadToken(_) => NL80211_WOWLAN_TCP_DATA_PAYLOAD_TOKEN,
            Self::DataInterval(_) => NL80211_WOWLAN_TCP_DATA_INTERVAL,
            Self::WakePayload(_) => NL80211_WOWLAN_TCP_WAKE_PAYLOAD,
            Self::WakeMask(_) => NL80211_WOWLAN_TCP_WAKE_MASK,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::SrcIpv4(v) | Self::DstIpv4(v) => {
                out.extend_from_slice(&v.octets())
            }
            Self::DstMac(v) => out.extend_from_slice(v),
            Self::SrcPort(d) | Self::DstPort(d) => append_u16(out, *d),
            Self::DataPayload(v) | Self::WakePayload(v) | Self::WakeMask(v) => {
                out.extend_from_slice(v)
            }
            Self::DataPayloadSeq(v) => return v.emit_value(out),
            Self::DataPayloadToken(v) => return v.emit_value(out),
            Self::DataInterval(d) => append_u32(out, *d),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211WowlanTcpAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_WOWLAN_TCP_SRC_IPV4 => Self::SrcIpv4(Ipv4Addr::from(
                parse_array::<4>(payload, "NL80211_WOWLAN_TCP_SRC_IPV4")?,
            )),
            NL80211_WOWLAN_TCP_DST_IPV4 => Self::DstIpv4(Ipv4Addr::from(
                parse_array::<4>(payload, "NL80211_WOWLAN_TCP_DST_IPV4")?,
            )),
            NL80211_WOWLAN_TCP_DST_MAC => Self::DstMac(parse_array(
                payload,
                "NL80211_WOWLAN_TCP_DST_MAC",
            )?),
            NL80211_WOWLAN_TCP_SRC_PORT => Self::SrcPort(
                parse_u16(payload)
                    .context("invalid NL80211_WOWLAN_TCP_SRC_PORT")?,
            ),
            NL80211_WOWLAN_TCP_DST_PORT => Self::DstPort(
                parse_u16(payload)
                    .context("invalid NL80211_WOWLAN_TCP_DST_PORT")?,
            ),
            NL80211_WOWLAN_TCP_DATA_PAYLOAD => {
                Self::DataPayload(payload.to_vec())
            }
            NL80211_WOWLAN_TCP_DATA_PAYLOAD_SEQ => {
                Self::DataPayloadSeq(Nl80211WowlanTcpDataSeq::parse(payload)?)
            }
            NL80211_WOWLAN_TCP_DATA_PAYLOAD_TOKEN => Self::DataPayloadToken(
                Nl80211WowlanTcpDataToken::parse(payload)?,
            ),
            NL80211_WOWLAN_TCP_DATA_INTERVAL => Self::DataInterval(
                parse_u32(payload)
                    .context("invalid NL80211_WOWLAN_TCP_DATA_INTERVAL")?,
            ),
            NL80211_WOWLAN_TCP_WAKE_PAYLOAD => {
                Self::WakePayload(payload.to_vec())
            }
            NL80211_WOWLAN_TCP_WAKE_MASK => Self::WakeMask(payload.to_vec()),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid NL80211_WOWLAN_TCP NLA (unknown kind)")?,
            ),
        })
    }
}

/// Sequence number of [Nl80211WowlanTcpAttr::DataPayloadSeq]
/// (`struct nl80211_wowlan_tcp_data_seq`).
///
/// Not to be confused with the TCP sequence numbers, the device writes this
/// sequence number into the payload of the data packets, in little endian.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct Nl80211WowlanTcpDataSeq {
    /// Starting value.
    pub start: u32,
    /// Offset of the sequence number in the data packet payload.
    pub offset: u32,
    /// Length of the sequence number to write, 1 through 4.
    pub len: u32,
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Nl80211WowlanTcpDataSeq {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload: [u8; 12] =
            parse_array(buf.as_ref(), "NL80211_WOWLAN_TCP_DATA_PAYLOAD_SEQ")?;
        Ok(Self {
            start: parse_u32(&payload[..4])?,
            offset: parse_u32(&payload[4..8])?,
            len: parse_u32(&payload[8..])?,
        })
    }
}

impl Emitable for Nl80211WowlanTcpDataSeq {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.start);
        append_u32(out, self.offset);
        append_u32(out, self.len);
        Ok(())
    }
}

/// Tokens of [Nl80211WowlanTcpAttr::DataPayloadToken]
/// (`struct nl80211_wowlan_tcp_data_token`).
///
/// The device writes the tokens one by one into the payload of the data
/// packets.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct Nl80211WowlanTcpDataToken {
    /// Offset of the token in the data packet payload.
    pub offset: u32,
    /// Length of each token.
    pub len: u32,
    /// Stream of data to be used for the tokens, the length must be a
    /// multiple of `len` for this to make sense.
    pub token_stream: Vec<u8>,
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Nl80211WowlanTcpDataToken {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload = buf.as_ref();
        let header: [u8; 8] =
            parse_array(payload, "NL80211_WOWLAN_TCP_DATA_PAYLOAD_TOKEN")?;
        Ok(Self {
            offset: parse_u32(&header[..4])?,
            len: parse_u32(&header[4..])?,
            token_stream: payload[header.len()..].to_vec(),
        })
    }
}

impl Emitable for Nl80211WowlanTcpDataToken {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.offset);
        append_u32(out, self.len);
        out.extend_from_slice(&self.token_stream);
        Ok(())
    }
}

/// Feature of the TCP connection wakeup of
/// [Nl80211WowlanTriggerSupport::TcpConnection].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211WowlanTcpSupport {
    /// Maximum length of the data packet payload.
    DataPayload(u32),
    /// A sequence number can be written into the data packet payload.
    DataPayloadSeq,
    /// Tokens can be written into the data packet payload.
    DataPayloadToken(Nl80211WowlanTcpDataTokenFeature),
    /// Maximum data packet interval in seconds.
    DataInterval(u32),
    /// Maximum length of the wake packet payload.
    WakePayload(u32),
    Other(DefaultNla),
}

impl Nla for Nl80211WowlanTcpSupport {
    fn kind(&self) -> u16 {
        match self {
            Self::DataPayload(_) => NL80211_WOWLAN_TCP_DATA_PAYLOAD,
            Self::DataPayloadSeq => NL80211_WOWLAN_TCP_DATA_PAYLOAD_SEQ,
            Self::DataPayloadToken(_) => NL80211_WOWLAN_TCP_DATA_PAYLOAD_TOKEN,
            Self::DataInterval(_) => NL80211_WOWLAN_TCP_DATA_INTERVAL,
            Self::WakePayload(_) => NL80211_WOWLAN_TCP_WAKE_PAYLOAD,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::DataPayloadSeq => Ok(()),
            Self::DataPayloadToken(v) => v.emit_value(out),
            Self::DataPayload(d)
            | Self::DataInterval(d)
            | Self::WakePayload(d) => {
                append_u32(out, *d);
                Ok(())
            }
            Self::Other(attr) => attr.emit_value(out),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211WowlanTcpSupport {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_WOWLAN_TCP_DATA_PAYLOAD => Self::DataPayload(
                parse_u32(payload)
                    .context("invalid NL80211_WOWLAN_TCP_DATA_PAYLOAD")?,
            ),
            NL80211_WOWLAN_TCP_DATA_PAYLOAD_SEQ => Self::DataPayloadSeq,
            NL80211_WOWLAN_TCP_DATA_PAYLOAD_TOKEN => Self::DataPayloadToken(
                Nl80211WowlanTcpDataTokenFeature::parse(payload)?,
            ),
            NL80211_WOWLAN_TCP_DATA_INTERVAL => Self::DataInterval(
                parse_u32(payload)
                    .context("invalid NL80211_WOWLAN_TCP_DATA_INTERVAL")?,
            ),
            NL80211_WOWLAN_TCP_WAKE_PAYLOAD => Self::WakePayload(
                parse_u32(payload)
                    .context("invalid NL80211_WOWLAN_TCP_WAKE_PAYLOAD")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid NL80211_WOWLAN_TCP NLA (unknown kind)")?,
            ),
        })
    }
}

/// Token feature of [Nl80211WowlanTcpSupport::DataPayloadToken]
/// (`struct nl80211_wowlan_tcp_data_token_feature`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct Nl80211WowlanTcpDataTokenFeature {
    /// Minimum token length.
    pub min_len: u32,
    /// Maximum token length.
    pub max_len: u32,
    /// Total available token buffer size, the maximum length of
    /// [Nl80211WowlanTcpDataToken::token_stream].
    pub bufsize: u32,
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Nl80211WowlanTcpDataTokenFeature
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload: [u8; 12] = parse_array(
            buf.as_ref(),
            "NL80211_WOWLAN_TCP_DATA_PAYLOAD_TOKEN feature",
        )?;
        Ok(Self {
            min_len: parse_u32(&payload[..4])?,
            max_len: parse_u32(&payload[4..8])?,
            bufsize: parse_u32(&payload[8..])?,
        })
    }
}

impl Emitable for Nl80211WowlanTcpDataTokenFeature {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.min_len);
        append_u32(out, self.max_len);
        append_u32(out, self.bufsize);
        Ok(())
    }
}
