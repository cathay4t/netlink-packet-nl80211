// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, NlaBuffer, Parseable,
};

use crate::bytes::emit_indexed_entry;

const NL80211_IFTYPE_UNSPECIFIED: u32 = 0;
const NL80211_IFTYPE_ADHOC: u32 = 1;
const NL80211_IFTYPE_STATION: u32 = 2;
const NL80211_IFTYPE_AP: u32 = 3;
const NL80211_IFTYPE_AP_VLAN: u32 = 4;
const NL80211_IFTYPE_WDS: u32 = 5;
const NL80211_IFTYPE_MONITOR: u32 = 6;
const NL80211_IFTYPE_MESH_POINT: u32 = 7;
const NL80211_IFTYPE_P2P_CLIENT: u32 = 8;
const NL80211_IFTYPE_P2P_GO: u32 = 9;
const NL80211_IFTYPE_P2P_DEVICE: u32 = 10;
const NL80211_IFTYPE_OCB: u32 = 11;
const NL80211_IFTYPE_NAN: u32 = 12;
const NL80211_IFTYPE_NAN_DATA: u32 = 13;
const NL80211_IFTYPE_PD: u32 = 14;

// Linux kernel data type `enum nl80211_iftype`
/// (virtual) interface types
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Nl80211Iftype {
    /// unspecified type, driver decides
    Unspecified,
    /// Independent BSS member, also known as IBSS
    Adhoc,
    /// Managed BSS member, also known as managed
    Station,
    /// Access point
    Ap,
    /// VLAN interface for access points; VLAN interfaces are a bit special in
    /// that they must always be tied to a pre-existing AP type interface.
    ApVlan,
    /// wireless distribution interface
    Wds,
    /// Monitor interface receiving all frames
    Monitor,
    /// Mesh point
    MeshPoint,
    /// P2P client
    P2pClient,
    /// P2P group owner
    P2pGo,
    /// P2P device interface type, this is not a netdev
    P2pDevice,
    /// Outside Context of a BSS, This mode corresponds to the MIB variable
    /// dot11OCBActivated=true
    Ocb,
    /// NAN device interface type (not a netdev)
    Nan,
    /// NAN data interface type (netdev)
    NanData,
    /// PD device interface type (not a netdev)
    Pd,
    Other(u32),
}

// In the interface type lists, such as NL80211_ATTR_SUPPORTED_IFTYPES, each
// interface type is an empty attribute whose type is the interface type.
impl Emitable for Nl80211Iftype {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_indexed_entry(out, u32::from(*self), &[])
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211Iftype {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self::from(u32::from(buf.kind_bare())))
    }
}

impl From<u32> for Nl80211Iftype {
    fn from(d: u32) -> Self {
        match d {
            NL80211_IFTYPE_UNSPECIFIED => Self::Unspecified,
            NL80211_IFTYPE_ADHOC => Self::Adhoc,
            NL80211_IFTYPE_STATION => Self::Station,
            NL80211_IFTYPE_AP => Self::Ap,
            NL80211_IFTYPE_AP_VLAN => Self::ApVlan,
            NL80211_IFTYPE_WDS => Self::Wds,
            NL80211_IFTYPE_MONITOR => Self::Monitor,
            NL80211_IFTYPE_MESH_POINT => Self::MeshPoint,
            NL80211_IFTYPE_P2P_CLIENT => Self::P2pClient,
            NL80211_IFTYPE_P2P_GO => Self::P2pGo,
            NL80211_IFTYPE_P2P_DEVICE => Self::P2pDevice,
            NL80211_IFTYPE_OCB => Self::Ocb,
            NL80211_IFTYPE_NAN => Self::Nan,
            NL80211_IFTYPE_NAN_DATA => Self::NanData,
            NL80211_IFTYPE_PD => Self::Pd,
            _ => Self::Other(d),
        }
    }
}

impl From<Nl80211Iftype> for u32 {
    fn from(v: Nl80211Iftype) -> u32 {
        match v {
            Nl80211Iftype::Unspecified => NL80211_IFTYPE_UNSPECIFIED,
            Nl80211Iftype::Adhoc => NL80211_IFTYPE_ADHOC,
            Nl80211Iftype::Station => NL80211_IFTYPE_STATION,
            Nl80211Iftype::Ap => NL80211_IFTYPE_AP,
            Nl80211Iftype::ApVlan => NL80211_IFTYPE_AP_VLAN,
            Nl80211Iftype::Wds => NL80211_IFTYPE_WDS,
            Nl80211Iftype::Monitor => NL80211_IFTYPE_MONITOR,
            Nl80211Iftype::MeshPoint => NL80211_IFTYPE_MESH_POINT,
            Nl80211Iftype::P2pClient => NL80211_IFTYPE_P2P_CLIENT,
            Nl80211Iftype::P2pGo => NL80211_IFTYPE_P2P_GO,
            Nl80211Iftype::P2pDevice => NL80211_IFTYPE_P2P_DEVICE,
            Nl80211Iftype::Ocb => NL80211_IFTYPE_OCB,
            Nl80211Iftype::Nan => NL80211_IFTYPE_NAN,
            Nl80211Iftype::NanData => NL80211_IFTYPE_NAN_DATA,
            Nl80211Iftype::Pd => NL80211_IFTYPE_PD,
            Nl80211Iftype::Other(d) => d,
        }
    }
}
