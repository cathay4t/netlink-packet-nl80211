// SPDX-License-Identifier: MIT

//! The Key Data field of EAPOL-Key frames (IEEE 802.11-2024 12.7.2).
//!
//! The Key Data field is a sequence of KDEs - vendor specific elements with
//! the IEEE 802.11 OUI 00-0F-AC or another OUI, such as the Wi-Fi Alliance
//! OUI 50-6F-9A - and elements such as the RSNE. Key Data that is encrypted
//! (the Encrypted Key Data bit of the Key Information field) has to be
//! decrypted before parsing it.

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, append_u8, parse_mac, DecodeError, EmitWriter, Emitable,
    EncodeError, EncodeErrorKind, Parseable, ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    bytes::{append_u16_le, parse_u16_le},
    element::{ElementContext, Ieee80211ElementBuffer, ELEMENT_ID_VENDOR},
    mac::ETH_ALEN,
    Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211Element,
    Ieee80211OperatingClass, Ieee80211Pmkid,
};

/// OUI of the KDEs defined in IEEE 802.11-2024 `Table 12-10`.
const KDE_OUI: [u8; 3] = [0x00, 0x0F, 0xAC];
/// Wi-Fi Alliance OUI, used by the Transition Disable KDE.
const WFA_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
const KDE_TYPE_GTK: u8 = 1;
const KDE_TYPE_MAC_ADDRESS: u8 = 3;
const KDE_TYPE_PMKID: u8 = 4;
const KDE_TYPE_IGTK: u8 = 9;
const KDE_TYPE_KEY_ID: u8 = 10;
const KDE_TYPE_OCI: u8 = 13;
const KDE_TYPE_BIGTK: u8 = 14;
const WFA_KDE_TYPE_TRANSITION_DISABLE: u8 = 0x20;
/// Octets of the OUI and Data Type fields that start the body of every KDE
/// (IEEE 802.11-2024 `Figure 12-37`).
const KDE_HEADER_LEN: usize = 4;
/// The Key ID subfield of the GTK KDE, of the Key ID KDE and of the Key Info
/// field of the GTK subelement of the FTE.
pub(crate) const KEY_ID_MASK: u8 = 0b11;
/// Octets of the Key ID and Reserved fields of the GTK KDE.
const GTK_KDE_HEADER_LEN: usize = 2;
/// Octets of the Key ID and IPN fields of the IGTK and BIGTK KDEs.
const MGMT_KEY_KDE_HEADER_LEN: usize = 8;

/// The Key Data field of an EAPOL-Key frame: its KDEs and elements in wire
/// order (IEEE 802.11-2024 12.7.2).
///
/// Parsing ignores the padding added before the NIST AES key wrap, a 0xdd
/// octet followed by zero or more 0x00 octets. Emitting does not add the
/// padding: the caller pads the Key Data before encrypting it.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct Ieee80211KeyData(pub Vec<Ieee80211KeyDataElement>);

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211KeyData {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        Self::parse_with_context(buf.as_ref(), ElementContext::default())
    }
}

impl<T: AsRef<[u8]> + ?Sized> ParseableParametrized<T, Ieee80211AkmSuite>
    for Ieee80211KeyData
{
    /// Parse FTEs using the negotiated AKM, regardless of advertised suites.
    fn parse_with_param(
        buf: &T,
        akm: Ieee80211AkmSuite,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_context(buf.as_ref(), ElementContext::with_akm(akm))
    }
}

impl Ieee80211KeyData {
    fn parse_with_context(
        mut buf: &[u8],
        mut context: ElementContext,
    ) -> Result<Self, DecodeError> {
        let mut elements = Vec::new();
        while !buf.is_empty() && !is_padding(buf) {
            let (header, body) = Ieee80211ElementBuffer::split(buf)?;
            elements.push(Ieee80211KeyDataElement::parse_body(
                header,
                body,
                &mut context,
            )?);
            buf = &buf[header.buffer_len()..];
        }
        Ok(Self(elements))
    }
}

impl Emitable for Ieee80211KeyData {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let mut group_cipher = None;
        for element in &self.0 {
            match element {
                Ieee80211KeyDataElement::Element(Ieee80211Element::Rsn(
                    rsn,
                )) => {
                    group_cipher = rsn.group_cipher;
                }
                Ieee80211KeyDataElement::Gtk(gtk)
                    if !gtk.matches_cipher(group_cipher) =>
                {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "GTK length {} does not match the RSNE group \
                             cipher",
                            gtk.gtk.len()
                        ),
                    ));
                }
                _ => {}
            }
            element.emit_nested(out)?;
        }
        Ok(())
    }
}

/// Whether `buf` is the Key Data padding: 0xdd followed by zero or more
/// 0x00 octets.
fn is_padding(buf: &[u8]) -> bool {
    buf.split_first().is_some_and(|(first, rest)| {
        *first == ELEMENT_ID_VENDOR && rest.iter().all(|octet| *octet == 0)
    })
}

/// A KDE or an element of the Key Data field of an EAPOL-Key frame (IEEE
/// 802.11-2024 12.7.2).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211KeyDataElement {
    /// GTK KDE (00-0F-AC:1).
    Gtk(Ieee80211GtkKde),
    /// MAC address KDE (00-0F-AC:3), e.g. the MLD MAC address of the
    /// sender.
    MacAddress([u8; ETH_ALEN]),
    /// PMKID KDE (00-0F-AC:4).
    Pmkid(Ieee80211Pmkid),
    /// IGTK KDE (00-0F-AC:9).
    Igtk(Ieee80211MgmtKeyKde),
    /// Key ID KDE (00-0F-AC:10): the key ID, 0 or 1, the Authenticator
    /// selected for the pairwise key with Extended Key ID.
    KeyId(u8),
    /// OCI KDE (00-0F-AC:13).
    Oci(Ieee80211Oci),
    /// BIGTK KDE (00-0F-AC:14).
    Bigtk(Ieee80211MgmtKeyKde),
    /// Wi-Fi Alliance Transition Disable KDE (50-6F-9A:32) with a
    /// one-octet Transition Disable Bitmap.
    TransitionDisable(Ieee80211TransitionDisable),
    /// A longer Transition Disable Bitmap (WPA3 v3.3 Table 4): flags
    /// from the first octet and all remaining octets in wire order.
    TransitionDisableExtended(Ieee80211TransitionDisable, Vec<u8>),
    /// An element, such as the RSNE or the RSNXE. Unknown KDEs and KDEs
    /// with invalid lengths, reserved bits or key IDs are kept as
    /// [`Ieee80211Element::Vendor`].
    Element(Ieee80211Element),
}

impl Ieee80211KeyDataElement {
    fn parse_body(
        header: &Ieee80211ElementBuffer,
        body: &[u8],
        context: &mut ElementContext,
    ) -> Result<Self, DecodeError> {
        if header.element_id == ELEMENT_ID_VENDOR {
            if let Some(kde) = Self::parse_kde(body, context.group_cipher) {
                return Ok(kde);
            }
        }
        Ok(Self::Element(Ieee80211Element::parse_body(
            header, body, context,
        )?))
    }

    /// The KDE held by the body of a vendor specific element, `None` when
    /// the KDE is unknown or its data does not match the KDE format.
    fn parse_kde(
        body: &[u8],
        group_cipher: Option<Ieee80211CipherSuite>,
    ) -> Option<Self> {
        let (&[oui0, oui1, oui2, data_type], data) =
            body.split_first_chunk::<KDE_HEADER_LEN>()?;
        Some(match ([oui0, oui1, oui2], data_type) {
            (KDE_OUI, KDE_TYPE_GTK) => {
                let gtk = Ieee80211GtkKde::parse(data).ok()?;
                return gtk
                    .matches_cipher(group_cipher)
                    .then_some(Self::Gtk(gtk));
            }
            (KDE_OUI, KDE_TYPE_MAC_ADDRESS) => {
                Self::MacAddress(parse_mac(data).ok()?)
            }
            (KDE_OUI, KDE_TYPE_PMKID)
                if data.len() == Ieee80211Pmkid::LENGTH =>
            {
                Self::Pmkid(Ieee80211Pmkid::parse(data).ok()?)
            }
            (KDE_OUI, KDE_TYPE_IGTK) => {
                Self::Igtk(Ieee80211MgmtKeyKde::parse(data).ok()?)
            }
            (KDE_OUI, KDE_TYPE_KEY_ID) => {
                let &[id @ 0..=1, 0] = data else {
                    return None;
                };
                Self::KeyId(id)
            }
            (KDE_OUI, KDE_TYPE_OCI) => {
                Self::Oci(Ieee80211Oci::parse(data).ok()?)
            }
            (KDE_OUI, KDE_TYPE_BIGTK) => {
                Self::Bigtk(Ieee80211MgmtKeyKde::parse(data).ok()?)
            }
            (WFA_OUI, WFA_KDE_TYPE_TRANSITION_DISABLE) => {
                let (&first, rest) = data.split_first()?;
                let flags = Ieee80211TransitionDisable::from_bits_retain(first);
                if rest.is_empty() {
                    Self::TransitionDisable(flags)
                } else {
                    Self::TransitionDisableExtended(flags, rest.to_vec())
                }
            }
            _ => return None,
        })
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211KeyDataElement {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (header, body) = Ieee80211ElementBuffer::split(buf.as_ref())?;
        Self::parse_body(header, body, &mut ElementContext::default())
    }
}

impl Emitable for Ieee80211KeyDataElement {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let mut data = Vec::new();
        let (oui, data_type) = match self {
            Self::Gtk(v) => {
                v.emit(&mut data)?;
                (KDE_OUI, KDE_TYPE_GTK)
            }
            Self::MacAddress(v) => {
                data.extend_from_slice(v);
                (KDE_OUI, KDE_TYPE_MAC_ADDRESS)
            }
            Self::Pmkid(v) => {
                v.emit(&mut data)?;
                (KDE_OUI, KDE_TYPE_PMKID)
            }
            Self::Igtk(v) => {
                v.emit(&mut data)?;
                (KDE_OUI, KDE_TYPE_IGTK)
            }
            Self::KeyId(v) => {
                if *v > 1 {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!("Invalid pairwise Key ID {v}: expected 0 or 1"),
                    ));
                }
                data.extend_from_slice(&[*v, 0]);
                (KDE_OUI, KDE_TYPE_KEY_ID)
            }
            Self::Oci(v) => {
                v.emit(&mut data)?;
                (KDE_OUI, KDE_TYPE_OCI)
            }
            Self::Bigtk(v) => {
                v.emit(&mut data)?;
                (KDE_OUI, KDE_TYPE_BIGTK)
            }
            Self::TransitionDisable(v) => {
                data.push(v.bits());
                (WFA_OUI, WFA_KDE_TYPE_TRANSITION_DISABLE)
            }
            Self::TransitionDisableExtended(flags, rest) => {
                data.push(flags.bits());
                data.extend_from_slice(rest);
                (WFA_OUI, WFA_KDE_TYPE_TRANSITION_DISABLE)
            }
            Self::Element(v) => return v.emit_nested(out),
        };
        let length =
            u8::try_from(KDE_HEADER_LEN + data.len()).map_err(|_| {
                EncodeError::too_large(format!(
                    "KDE {oui:02x?}:{data_type} does not fit in an element: \
                     {} octets of data",
                    data.len()
                ))
            })?;
        append_bytes(
            out,
            Ieee80211ElementBuffer::new(ELEMENT_ID_VENDOR, length).as_bytes(),
        );
        append_bytes(out, &oui);
        append_u8(out, data_type);
        append_bytes(out, &data);
        Ok(())
    }
}

/// The Key ID subfield holding `key_id`, an error when `key_id` does not
/// fit in its two bits.
pub(crate) fn check_key_id(key_id: u8) -> Result<u8, EncodeError> {
    if key_id & !KEY_ID_MASK == 0 {
        Ok(key_id)
    } else {
        Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!("Key ID {key_id} does not fit in the 2-bit Key ID field"),
        ))
    }
}

/// Data of the GTK KDE (IEEE 802.11-2024 `Figure 12-38`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211GtkKde {
    /// Key ID of the GTK, 0 to 3.
    pub key_id: u8,
    /// The GTK.
    pub gtk: Vec<u8>,
}

impl Ieee80211GtkKde {
    pub fn new(key_id: u8, gtk: Vec<u8>) -> Self {
        Self { key_id, gtk }
    }

    // IEEE 802.11-2024 Table 12-8 and Linux enum ieee80211_key_len.
    fn matches_cipher(&self, cipher: Option<Ieee80211CipherSuite>) -> bool {
        use Ieee80211CipherSuite::{
            Ccmp128, Ccmp256, Gcmp128, Gcmp256, Other, Sms4, Tkip, Wep104,
            Wep40,
        };

        let len = match cipher {
            None | Some(Other(_)) => return true,
            Some(Wep40) => 5,
            Some(Wep104) => 13,
            Some(Ccmp128 | Gcmp128) => 16,
            Some(Tkip | Ccmp256 | Gcmp256 | Sms4) => 32,
            _ => return false,
        };
        self.gtk.len() == len
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211GtkKde {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (&[key_id, reserved], gtk) = buf
            .split_first_chunk::<GTK_KDE_HEADER_LEN>()
            .ok_or_else(|| {
                DecodeError::buffer_too_small(buf.len(), GTK_KDE_HEADER_LEN)
            })?;
        if key_id & !KEY_ID_MASK != 0 || reserved != 0 {
            return Err("Reserved bits set in GTK KDE".into());
        }
        if gtk.is_empty() {
            return Err("Empty GTK in GTK KDE".into());
        }
        Ok(Self::new(key_id, gtk.to_vec()))
    }
}

impl Emitable for Ieee80211GtkKde {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.gtk.is_empty() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "Empty GTK in GTK KDE",
            ));
        }
        append_u8(out, check_key_id(self.key_id)?);
        append_u8(out, 0);
        append_bytes(out, &self.gtk);
        Ok(())
    }
}

/// Data of the IGTK KDE or of the BIGTK KDE (IEEE 802.11-2024
/// `Figure 12-44` and `Figure 12-49`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211MgmtKeyKde {
    /// Key ID: 4 or 5 for an IGTK, 6 or 7 for a BIGTK.
    pub key_id: u16,
    /// The IPN of an IGTK or the BIPN of a BIGTK: the initial value of the
    /// receive replay counter, least significant octet first.
    pub ipn: [u8; 6],
    /// The IGTK or BIGTK.
    pub key: Vec<u8>,
}

impl Ieee80211MgmtKeyKde {
    pub fn new(key_id: u16, ipn: [u8; 6], key: Vec<u8>) -> Self {
        Self { key_id, ipn, key }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211MgmtKeyKde {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (header, key) = buf
            .split_first_chunk::<MGMT_KEY_KDE_HEADER_LEN>()
            .ok_or_else(|| {
                DecodeError::buffer_too_small(
                    buf.len(),
                    MGMT_KEY_KDE_HEADER_LEN,
                )
            })?;
        let (key_id, ipn) = header.split_at(2);
        let mut ret = Self {
            key_id: parse_u16_le(key_id)?,
            ipn: [0; 6],
            key: key.to_vec(),
        };
        ret.ipn.copy_from_slice(ipn);
        Ok(ret)
    }
}

impl Emitable for Ieee80211MgmtKeyKde {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16_le(out, self.key_id);
        append_bytes(out, &self.ipn);
        append_bytes(out, &self.key);
        Ok(())
    }
}

bitflags::bitflags! {
    /// Transition Disable Bitmap of the Wi-Fi Alliance Transition Disable
    /// KDE (WPA3 Specification v3.3 `Table 5`): the transition modes the AP
    /// disables.
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211TransitionDisable: u8 {
        /// WPA3-Personal only: no PSK or FT-PSK AKM.
        const Wpa3Personal = 1 << 0;
        /// SAE-PK only.
        const SaePk = 1 << 1;
        /// WPA3-Enterprise only: no IEEE 802.1X AKM using SHA-1.
        const Wpa3Enterprise = 1 << 2;
        /// Wi-Fi Enhanced Open only: no open system without encryption.
        const EnhancedOpen = 1 << 3;
        const _ = !0;
    }
}

/// Raw wire layout of the Operating Channel Information of the OCI KDE
/// (IEEE 802.11-2024 `Figure 12-48`).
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
struct Ieee80211OciBuffer {
    operating_class: u8,
    channel: u8,
    segment: u8,
}

/// Operating Channel Information of the OCI KDE (IEEE 802.11-2024
/// `Figure 12-48`), carried in EAPOL-Key frames when Operating Channel
/// Validation is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211Oci {
    /// Global operating class (IEEE 802.11-2024 Annex E, `Table E-4`).
    pub operating_class: u8,
    /// Primary Channel Number.
    pub channel: u8,
    /// Frequency Segment 1 Channel Number, 0 unless the channel is an
    /// 80+80 MHz channel.
    pub segment: u8,
}

impl Ieee80211Oci {
    pub fn new(operating_class: u8, channel: u8, segment: u8) -> Self {
        Self {
            operating_class,
            channel,
            segment,
        }
    }

    /// Derive the OCI (operating class, channel, segment 0) for a BSS
    /// frequency. 20 MHz primary-channel mapping only: 2.4 GHz uses
    /// operating class 81 (channels 1-13), 5 GHz uses the global
    /// operating classes 115, 118, 121, and 125 by channel range.
    /// Frequencies without a mapping (e.g. 6 GHz or the 5 MHz 2.4 GHz
    /// channel 14) return `None`.
    pub fn from_freq(freq_mhz: u32) -> Option<Self> {
        if (2412..=2472).contains(&freq_mhz) && (freq_mhz - 2407) % 5 == 0 {
            let channel = u8::try_from((freq_mhz - 2407) / 5).ok()?;
            return Some(Self::new(81, channel, 0));
        }
        if freq_mhz >= 5000 && (freq_mhz - 5000) % 5 == 0 {
            let channel = (freq_mhz - 5000) / 5;
            let operating_class = match channel {
                36..=48 => 115,
                52..=64 => 118,
                100..=144 => 121,
                149..=177 => 125,
                _ => return None,
            };
            let channel = u8::try_from(channel).ok()?;
            return Some(Self::new(operating_class, channel, 0));
        }
        None
    }

    pub(crate) fn buffer_len(&self) -> usize {
        size_of::<Ieee80211OciBuffer>()
    }

    /// Whether this OCI refers to the same primary frequency as the given
    /// frequency, using the global operating class and primary channel
    /// mapping. The segment and channel width are not checked.
    pub fn matches_freq(self, freq_mhz: u32) -> bool {
        Ieee80211OperatingClass::from(self.operating_class)
            .channel_to_freq(self.channel)
            .is_some_and(|freq| freq == freq_mhz)
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211Oci {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let oci = Ieee80211OciBuffer::ref_from_bytes(buf).map_err(|_| {
            DecodeError::from(format!(
                "Invalid Operating Channel Information, expecting {} octets, \
                 got {buf:?}",
                size_of::<Ieee80211OciBuffer>()
            ))
        })?;
        Ok(Self::new(oci.operating_class, oci.channel, oci.segment))
    }
}

impl Emitable for Ieee80211Oci {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let oci = Ieee80211OciBuffer {
            operating_class: self.operating_class,
            channel: self.channel,
            segment: self.segment,
        };
        append_bytes(out, oci.as_bytes());
        Ok(())
    }
}
