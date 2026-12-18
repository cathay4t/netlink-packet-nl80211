// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Nla,
    NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::Nl80211Attr;

/// One link of a multi-link device in [`Nl80211Attr::MloLinks`].
///
/// The attributes of a link share the namespace of [`Nl80211Attr`], e.g.
/// [`Nl80211Attr::MloLinkId`] and [`Nl80211Attr::Mac`].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211MloLink {
    /// Netlink attribute kind for this array entry. The kernel numbers the
    /// links of an interface by link ID plus one and those of connect and
    /// roam events from one. wpa_supplicant numbers every link 0.
    pub index: u16,
    pub attributes: Vec<Nl80211Attr>,
}

impl Nl80211MloLink {
    pub fn new(index: u16, attributes: Vec<Nl80211Attr>) -> Self {
        Self { index, attributes }
    }
}

impl Nla for Nl80211MloLink {
    fn kind(&self) -> u16 {
        self.index | NLA_F_NESTED
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211MloLink {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let index = buf.kind_bare();
        Ok(Self {
            index,
            attributes: Vec::<Nl80211Attr>::parse(buf)
                .with_context(|| format!("Invalid MLO link {index}"))?,
        })
    }
}
