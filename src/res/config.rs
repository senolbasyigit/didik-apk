//! Device configurations: the qualifiers in names such as `values-tr-night`.

use didik_core::{Reader, Result};
use std::fmt;

/// The conditions under which a resource value is used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub struct Config {
    pub mcc: u16,
    pub mnc: u16,
    pub language: [u8; 2],
    pub region: [u8; 2],
    pub script: [u8; 4],
    pub variant: [u8; 8],
    pub numbering: [u8; 8],
    /// The script was derived from the language and is not part of the name.
    pub script_computed: bool,
    pub orientation: u8,
    pub touchscreen: u8,
    pub density: u16,
    pub keyboard: u8,
    pub navigation: u8,
    pub input_flags: u8,
    pub grammatical_gender: u8,
    pub width_px: u16,
    pub height_px: u16,
    pub sdk: u16,
    pub minor: u16,
    pub layout: u8,
    pub ui_mode: u8,
    pub smallest_width: u16,
    pub width: u16,
    pub height: u16,
    pub layout2: u8,
    pub color_mode: u8,
}

impl Config {
    /// Reads a configuration. Files from older tools end early; what is not
    /// there counts as "any".
    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let size = u64::from(r.u32()?).max(4);
        let start = r.position() as u64;
        let own = r.sub(start, size - 4)?;
        r.skip(size - 4)?;
        let mut data = [0u8; 60];
        let n = own.bytes().len().min(data.len());
        data[..n].copy_from_slice(&own.bytes()[..n]);
        let mut r = Reader::new(&data);
        Ok(Self {
            mcc: r.u16()?,
            mnc: r.u16()?,
            language: r.array()?,
            region: r.array()?,
            orientation: r.u8()?,
            touchscreen: r.u8()?,
            density: r.u16()?,
            keyboard: r.u8()?,
            navigation: r.u8()?,
            input_flags: r.u8()?,
            grammatical_gender: r.u8()?,
            width_px: r.u16()?,
            height_px: r.u16()?,
            sdk: r.u16()?,
            minor: r.u16()?,
            layout: r.u8()?,
            ui_mode: r.u8()?,
            smallest_width: r.u16()?,
            width: r.u16()?,
            height: r.u16()?,
            script: r.array()?,
            variant: r.array()?,
            layout2: r.u8()?,
            color_mode: r.u8()?,
            script_computed: {
                r.skip(2)?;
                r.u8()? != 0
            },
            numbering: r.array()?,
        })
    }

    /// True when the value applies to every device.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn locale(&self) -> String {
        let language = letters(self.language, b'a');
        if language.is_empty() {
            return String::new();
        }
        let region = letters(self.region, b'0');
        let script = match self.script_computed {
            true => String::new(),
            false => ascii(&self.script),
        };
        let variant = ascii(&self.variant);
        let numbering = ascii(&self.numbering);
        if script.is_empty() && variant.is_empty() && numbering.is_empty() {
            return match region.is_empty() {
                true => language,
                false => format!("{language}-r{region}"),
            };
        }
        let mut out = format!("b+{language}");
        for part in [script, region, variant] {
            if !part.is_empty() {
                out.push('+');
                out.push_str(&part);
            }
        }
        if !numbering.is_empty() {
            out.push_str("+u+nu+");
            out.push_str(&numbering);
        }
        out
    }
}

fn ascii(bytes: &[u8]) -> String {
    let used = bytes.iter().take_while(|&&b| b != 0);
    used.map(|&b| {
        if b.is_ascii_alphanumeric() {
            b as char
        } else {
            '?'
        }
    })
    .collect()
}

/// Two letters as they are, or three letters packed into 15 bits.
fn letters([a, b]: [u8; 2], base: u8) -> String {
    if a & 0x80 == 0 {
        return ascii(&[a, b]);
    }
    let packed = [b & 0x1f, b >> 5 | (a & 3) << 3, a >> 2 & 0x1f];
    ascii(&packed.map(|x| x + base))
}

fn number(parts: &mut Vec<String>, n: u16, prefix: &str, suffix: &str) {
    if n != 0 {
        parts.push(format!("{prefix}{n}{suffix}"));
    }
}

fn named(parts: &mut Vec<String>, value: u8, names: &[&str]) {
    if value != 0 {
        let known = names.get(usize::from(value) - 1).filter(|n| !n.is_empty());
        parts.push(known.map_or_else(|| format!("unknown{value}"), |n| (*n).to_owned()));
    }
}

/// The qualifiers in the order resource folders use, without a leading dash.
/// Empty for the default configuration.
impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = Vec::new();
        number(&mut parts, self.mcc, "mcc", "");
        if self.mnc == 0xffff {
            parts.push("mnc00".into());
        } else if self.mnc != 0 {
            parts.push(format!("mnc{:02}", self.mnc));
        }
        parts.push(self.locale());
        named(
            &mut parts,
            self.grammatical_gender & 3,
            &["neuter", "feminine", "masculine"],
        );
        named(&mut parts, self.layout >> 6, &["ldltr", "ldrtl"]);
        number(&mut parts, self.smallest_width, "sw", "dp");
        number(&mut parts, self.width, "w", "dp");
        number(&mut parts, self.height, "h", "dp");
        named(
            &mut parts,
            self.layout & 0xf,
            &["small", "normal", "large", "xlarge"],
        );
        named(&mut parts, self.layout >> 4 & 3, &["notlong", "long"]);
        named(&mut parts, self.layout2 & 3, &["notround", "round"]);
        named(&mut parts, self.color_mode & 3, &["nowidecg", "widecg"]);
        named(&mut parts, self.color_mode >> 2 & 3, &["lowdr", "highdr"]);
        named(&mut parts, self.orientation, &["port", "land", "square"]);
        named(
            &mut parts,
            self.ui_mode & 0xf,
            &[
                "",
                "desk",
                "car",
                "television",
                "appliance",
                "watch",
                "vrheadset",
            ],
        );
        named(&mut parts, self.ui_mode >> 4 & 3, &["notnight", "night"]);
        match self.density {
            0 => {}
            120 => parts.push("ldpi".into()),
            160 => parts.push("mdpi".into()),
            213 => parts.push("tvdpi".into()),
            240 => parts.push("hdpi".into()),
            320 => parts.push("xhdpi".into()),
            480 => parts.push("xxhdpi".into()),
            640 => parts.push("xxxhdpi".into()),
            0xfffe => parts.push("anydpi".into()),
            0xffff => parts.push("nodpi".into()),
            n => parts.push(format!("{n}dpi")),
        }
        named(
            &mut parts,
            self.touchscreen,
            &["notouch", "stylus", "finger"],
        );
        named(
            &mut parts,
            self.input_flags & 3,
            &["keysexposed", "keyshidden", "keyssoft"],
        );
        named(&mut parts, self.keyboard, &["nokeys", "qwerty", "12key"]);
        named(
            &mut parts,
            self.input_flags >> 2 & 3,
            &["navexposed", "navhidden"],
        );
        named(
            &mut parts,
            self.navigation,
            &["nonav", "dpad", "trackball", "wheel"],
        );
        if self.width_px != 0 || self.height_px != 0 {
            parts.push(format!("{}x{}", self.width_px, self.height_px));
        }
        if self.sdk != 0 {
            let minor = match self.minor {
                0 => String::new(),
                n => format!(".{n}"),
            };
            parts.push(format!("v{}{minor}", self.sdk));
        }
        parts.retain(|p| !p.is_empty());
        f.write_str(&parts.join("-"))
    }
}
