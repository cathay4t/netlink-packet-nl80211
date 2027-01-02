// SPDX-License-Identifier: MIT

const NL80211_CHAN_WIDTH_20_NOHT: u32 = 0;
const NL80211_CHAN_WIDTH_20: u32 = 1;
const NL80211_CHAN_WIDTH_40: u32 = 2;
const NL80211_CHAN_WIDTH_80: u32 = 3;
const NL80211_CHAN_WIDTH_80P80: u32 = 4;
const NL80211_CHAN_WIDTH_160: u32 = 5;
const NL80211_CHAN_WIDTH_5: u32 = 6;
const NL80211_CHAN_WIDTH_10: u32 = 7;
const NL80211_CHAN_WIDTH_1: u32 = 8;
const NL80211_CHAN_WIDTH_2: u32 = 9;
const NL80211_CHAN_WIDTH_4: u32 = 10;
const NL80211_CHAN_WIDTH_8: u32 = 11;
const NL80211_CHAN_WIDTH_16: u32 = 12;
const NL80211_CHAN_WIDTH_320: u32 = 13;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Nl80211ChannelWidth {
    NoHt20,
    Mhz1,
    Mhz2,
    Mhz4,
    Mhz5,
    Mhz8,
    Mhz10,
    Mhz16,
    Mhz20,
    Mhz40,
    Mhz80,
    Mhz80Plus80,
    Mhz160,
    Mhz320,
    Other(u32),
}

impl From<u32> for Nl80211ChannelWidth {
    fn from(d: u32) -> Self {
        match d {
            NL80211_CHAN_WIDTH_20_NOHT => Self::NoHt20,
            NL80211_CHAN_WIDTH_20 => Self::Mhz20,
            NL80211_CHAN_WIDTH_40 => Self::Mhz40,
            NL80211_CHAN_WIDTH_80 => Self::Mhz80,
            NL80211_CHAN_WIDTH_80P80 => Self::Mhz80Plus80,
            NL80211_CHAN_WIDTH_160 => Self::Mhz160,
            NL80211_CHAN_WIDTH_5 => Self::Mhz5,
            NL80211_CHAN_WIDTH_10 => Self::Mhz10,
            NL80211_CHAN_WIDTH_1 => Self::Mhz1,
            NL80211_CHAN_WIDTH_2 => Self::Mhz2,
            NL80211_CHAN_WIDTH_4 => Self::Mhz4,
            NL80211_CHAN_WIDTH_8 => Self::Mhz8,
            NL80211_CHAN_WIDTH_16 => Self::Mhz16,
            NL80211_CHAN_WIDTH_320 => Self::Mhz320,
            _ => Self::Other(d),
        }
    }
}

impl From<Nl80211ChannelWidth> for u32 {
    fn from(v: Nl80211ChannelWidth) -> u32 {
        match v {
            Nl80211ChannelWidth::NoHt20 => NL80211_CHAN_WIDTH_20_NOHT,
            Nl80211ChannelWidth::Mhz20 => NL80211_CHAN_WIDTH_20,
            Nl80211ChannelWidth::Mhz40 => NL80211_CHAN_WIDTH_40,
            Nl80211ChannelWidth::Mhz80 => NL80211_CHAN_WIDTH_80,
            Nl80211ChannelWidth::Mhz80Plus80 => NL80211_CHAN_WIDTH_80P80,
            Nl80211ChannelWidth::Mhz160 => NL80211_CHAN_WIDTH_160,
            Nl80211ChannelWidth::Mhz5 => NL80211_CHAN_WIDTH_5,
            Nl80211ChannelWidth::Mhz10 => NL80211_CHAN_WIDTH_10,
            Nl80211ChannelWidth::Mhz1 => NL80211_CHAN_WIDTH_1,
            Nl80211ChannelWidth::Mhz2 => NL80211_CHAN_WIDTH_2,
            Nl80211ChannelWidth::Mhz4 => NL80211_CHAN_WIDTH_4,
            Nl80211ChannelWidth::Mhz8 => NL80211_CHAN_WIDTH_8,
            Nl80211ChannelWidth::Mhz16 => NL80211_CHAN_WIDTH_16,
            Nl80211ChannelWidth::Mhz320 => NL80211_CHAN_WIDTH_320,
            Nl80211ChannelWidth::Other(d) => d,
        }
    }
}
