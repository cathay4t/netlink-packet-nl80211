// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Nla, NlaBuffer, NlasIterator, Parseable,
};

use crate::Nl80211Attr;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211ExtendedCapability(pub Vec<u8>);

//TODO: 802.11-2020 section `9.4.2.26 Extended Capabilities element` has
//      definition on every bit, we can expose getter and setter function
//      when required.
impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ExtendedCapability {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        Ok(Self(buf.as_ref().to_vec()))
    }
}

impl Emitable for Ieee80211ExtendedCapability {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, self.0.as_slice());
        Ok(())
    }
}

impl std::ops::Deref for Ieee80211ExtendedCapability {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Nl80211IftypeExtCapas(pub(crate) Vec<Nl80211IftypeExtCapa>);

impl std::ops::Deref for Nl80211IftypeExtCapas {
    type Target = Vec<Nl80211IftypeExtCapa>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211IftypeExtCapas {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        let mut capas: Vec<Nl80211IftypeExtCapa> = Vec::new();
        for nla in NlasIterator::new(payload)? {
            capas.push(Nl80211IftypeExtCapa::parse(&nla)?);
        }
        Ok(Self(capas))
    }
}

impl From<&Vec<Nl80211IftypeExtCapa>> for Nl80211IftypeExtCapas {
    fn from(v: &Vec<Nl80211IftypeExtCapa>) -> Self {
        Self(v.clone())
    }
}

impl From<Nl80211IftypeExtCapas> for Vec<Nl80211IftypeExtCapa> {
    fn from(v: Nl80211IftypeExtCapas) -> Vec<Nl80211IftypeExtCapa> {
        v.0
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211IftypeExtCapa {
    /// Zero-based netlink attribute kind for this array entry. The entries
    /// of a split wiphy dump continue the numbering of the previous message.
    pub index: u16,
    pub attributes: Vec<Nl80211Attr>,
}

impl Nl80211IftypeExtCapa {
    pub fn new(index: u16, attributes: Vec<Nl80211Attr>) -> Self {
        Self { index, attributes }
    }
}

impl Nla for Nl80211IftypeExtCapa {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }

    fn kind(&self) -> u16 {
        self.index
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211IftypeExtCapa {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let index = buf.kind_bare();
        let payload = buf.value();
        let mut attributes: Vec<Nl80211Attr> = Vec::new();
        let err_msg =
            format!("Invalid NL80211_ATTR_IFTYPE_EXT_CAPA {payload:?}");
        for nla in NlasIterator::new(payload)? {
            attributes.push(Nl80211Attr::parse(&nla).context(err_msg.clone())?);
        }
        Ok(Self { index, attributes })
    }
}
