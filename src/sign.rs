//! Who signed an APK. Signatures are found and described, not validated.

use didik_core::hash::sha256;
use didik_core::text::safe;
use didik_core::{Error, Reader, Result, Span};

/// A certificate, as far as it is needed to recognize a signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// SHA-256 of the encoded certificate, the usual fingerprint.
    pub sha256: [u8; 32],
    /// Subject, for example `CN=Example, O=Example Inc`.
    pub subject: String,
    /// Issuer. The same as the subject for nearly all app certificates.
    pub issuer: String,
    /// Validity as written: `YYMMDDhhmmssZ` or `YYYYMMDDhhmmssZ`.
    pub not_before: String,
    /// End of the validity.
    pub not_after: String,
    /// The encoded certificate.
    pub at: Span,
}

/// One signer of a signature block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// Certificates. The first belongs to the key that signed.
    pub certificates: Vec<Certificate>,
    /// Signature algorithms.
    pub algorithms: Vec<u32>,
    /// API levels the signer is for. Version 3 and later.
    pub sdk: Option<(u32, u32)>,
    /// Number of certificates in the rotation history. Version 3 and later.
    pub history: usize,
    /// The signer.
    pub at: Span,
}

/// The name of a signature algorithm.
pub fn algorithm_name(id: u32) -> &'static str {
    match id {
        0x0101 => "RSA-PSS SHA-256",
        0x0102 => "RSA-PSS SHA-512",
        0x0103 => "RSA SHA-256",
        0x0104 => "RSA SHA-512",
        0x0201 => "ECDSA SHA-256",
        0x0202 => "ECDSA SHA-512",
        0x0301 => "DSA SHA-256",
        0x0421 => "RSA SHA-256, verity",
        0x0423 => "ECDSA SHA-256, verity",
        0x0425 => "DSA SHA-256, verity",
        _ => "unknown algorithm",
    }
}

/// Signers and certificates per signer that are read.
const MAX_ITEMS: usize = 32;
const ROTATION_HISTORY: u32 = 0x3ba0_6f8c;

/// The next field, which starts with its length in 32 bits.
fn field<'a>(r: &mut Reader<'a>) -> Result<Reader<'a>> {
    let len = r.u32()?;
    let out = r.sub(r.position() as u64, len.into())?;
    r.skip(len.into())?;
    Ok(out)
}

fn span_of(r: &Reader<'_>) -> Span {
    Span {
        offset: r.offset() - r.position() as u64,
        len: r.bytes().len() as u64,
    }
}

/// Reads the signers of a version 2 block, or of a version 3 block when
/// `ranges` is set. `base` is the absolute offset of `data`.
pub fn block(data: &[u8], base: u64, ranges: bool) -> Result<Vec<Signer>> {
    let mut signers = field(&mut Reader::new(data).with_base(base))?;
    let mut out = Vec::new();
    while !signers.is_empty() {
        if out.len() == MAX_ITEMS {
            return Err(Error::limit(signers.offset(), "too many signers"));
        }
        let mut signer = field(&mut signers)?;
        let at = span_of(&signer);
        let mut signed = field(&mut signer)?;
        field(&mut signed)?;
        let certificates = certificates(&mut field(&mut signed)?)?;
        let mut sdk = None;
        if ranges {
            signed.skip(8)?;
            sdk = Some((signer.u32()?, signer.u32()?));
        }
        let mut attributes = field(&mut signed)?;
        let mut history = 0;
        while ranges && !attributes.is_empty() {
            let mut attribute = field(&mut attributes)?;
            if attribute.u32()? == ROTATION_HISTORY {
                attribute.skip(4)?;
                while !attribute.is_empty() && history < MAX_ITEMS {
                    field(&mut attribute)?;
                    history += 1;
                }
            }
        }
        let mut signatures = field(&mut signer)?;
        let mut algorithms = Vec::new();
        while !signatures.is_empty() && algorithms.len() < MAX_ITEMS {
            algorithms.push(field(&mut signatures)?.u32()?);
        }
        out.push(Signer {
            certificates,
            algorithms,
            sdk,
            history,
            at,
        });
    }
    Ok(out)
}

fn certificates(r: &mut Reader<'_>) -> Result<Vec<Certificate>> {
    let mut out = Vec::new();
    while !r.is_empty() {
        if out.len() == MAX_ITEMS {
            return Err(Error::limit(r.offset(), "too many certificates"));
        }
        out.push(certificate(&field(r)?)?);
    }
    Ok(out)
}

/// Reads the signer of a version 4 signature, the separate `.idsig` file.
pub fn idsig(data: &[u8]) -> Result<Signer> {
    let mut r = Reader::new(data);
    let version = r.u32()?;
    if version != 2 {
        return Err(Error::unsupported(
            0,
            format!("format {version} of an idsig file"),
        ));
    }
    field(&mut r)?;
    let mut info = field(&mut r)?;
    let at = span_of(&info);
    field(&mut info)?;
    let certificate = certificate(&field(&mut info)?)?;
    field(&mut info)?;
    field(&mut info)?;
    Ok(Signer {
        certificates: vec![certificate],
        algorithms: vec![info.u32()?],
        sdk: None,
        history: 0,
        at,
    })
}

/// One element of the encoding that certificates use (DER).
struct Element<'a> {
    tag: u8,
    /// The element, header included.
    whole: Reader<'a>,
    /// Its contents.
    body: Reader<'a>,
}

fn element<'a>(r: &mut Reader<'a>) -> Result<Element<'a>> {
    let start = r.position() as u64;
    let at = r.offset();
    let tag = r.u8()?;
    if tag & 0x1f == 0x1f {
        return Err(Error::unsupported(at, "a tag of several bytes"));
    }
    let first = r.u8()?;
    let len = match first {
        0..=0x7f => u64::from(first),
        0x81..=0x84 => {
            let mut len = 0;
            for _ in 0..first & 0x7f {
                len = len << 8 | u64::from(r.u8()?);
            }
            len
        }
        _ => return Err(Error::unsupported(at, "a length of this form")),
    };
    let body = r.sub(r.position() as u64, len)?;
    r.skip(len)?;
    Ok(Element {
        tag,
        whole: r.sub(start, r.position() as u64 - start)?,
        body,
    })
}

fn expect<'a>(r: &mut Reader<'a>, tag: u8) -> Result<Element<'a>> {
    let at = r.offset();
    let e = element(r)?;
    if e.tag != tag {
        let text = format!("element {:#04x}, expected {tag:#04x}", e.tag);
        return Err(Error::malformed(at, text));
    }
    Ok(e)
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OID: u8 = 0x06;

/// Serial number and issuer, which identify a certificate in a signature.
fn identity<'a>(certificate: &Reader<'a>) -> Result<(&'a [u8], &'a [u8])> {
    let mut tbs = expect(
        &mut expect(&mut certificate.clone(), SEQUENCE)?.body,
        SEQUENCE,
    )?
    .body;
    if tbs.peek(1) == Some(&[0xa0]) {
        element(&mut tbs)?;
    }
    let serial = expect(&mut tbs, INTEGER)?;
    expect(&mut tbs, SEQUENCE)?;
    let issuer = expect(&mut tbs, SEQUENCE)?;
    Ok((serial.body.bytes(), issuer.whole.bytes()))
}

fn certificate(r: &Reader<'_>) -> Result<Certificate> {
    let mut outer = r.clone();
    let whole = expect(&mut outer, SEQUENCE)?;
    let mut tbs = expect(&mut whole.body.clone(), SEQUENCE)?.body;
    if tbs.peek(1) == Some(&[0xa0]) {
        element(&mut tbs)?;
    }
    expect(&mut tbs, INTEGER)?;
    expect(&mut tbs, SEQUENCE)?;
    let issuer = name(&mut expect(&mut tbs, SEQUENCE)?.body)?;
    let mut validity = expect(&mut tbs, SEQUENCE)?.body;
    let mut time = || -> Result<String> {
        let e = element(&mut validity)?;
        let text = e.body.bytes();
        Ok(didik_core::text::safe_bytes(&text[..text.len().min(32)]))
    };
    let (not_before, not_after) = (time()?, time()?);
    let subject = name(&mut expect(&mut tbs, SEQUENCE)?.body)?;
    Ok(Certificate {
        sha256: sha256(r.bytes()),
        subject,
        issuer,
        not_before,
        not_after,
        at: span_of(r),
    })
}

/// A distinguished name, last part first as is usual in text.
fn name(r: &mut Reader<'_>) -> Result<String> {
    let mut parts = Vec::new();
    while !r.is_empty() && parts.len() < MAX_ITEMS {
        let mut set = expect(r, SET)?.body;
        let mut pair = expect(&mut set, SEQUENCE)?.body;
        let oid = expect(&mut pair, OID)?.body.bytes();
        let value = element(&mut pair)?;
        let key = match oid {
            [0x55, 4, 3] => "CN".to_owned(),
            [0x55, 4, 4] => "SURNAME".to_owned(),
            [0x55, 4, 5] => "SERIALNUMBER".to_owned(),
            [0x55, 4, 6] => "C".to_owned(),
            [0x55, 4, 7] => "L".to_owned(),
            [0x55, 4, 8] => "ST".to_owned(),
            [0x55, 4, 9] => "STREET".to_owned(),
            [0x55, 4, 10] => "O".to_owned(),
            [0x55, 4, 11] => "OU".to_owned(),
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1] => "EMAILADDRESS".to_owned(),
            other => format!("OID.{}", dotted(other)),
        };
        let bytes = value.body.bytes();
        let bytes = &bytes[..bytes.len().min(512)];
        let text = match value.tag {
            // BMPString: UTF-16, big endian.
            0x1e => {
                let units = bytes.as_chunks().0.iter().map(|b| u16::from_be_bytes(*b));
                char::decode_utf16(units)
                    .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect()
            }
            // TeletexString is Latin-1 in practice.
            0x14 => bytes.iter().map(|&b| b as char).collect(),
            _ => String::from_utf8_lossy(bytes).into_owned(),
        };
        parts.push(format!("{key}={}", safe(&text)));
    }
    parts.reverse();
    Ok(parts.join(", "))
}

fn dotted(oid: &[u8]) -> String {
    let mut out = Vec::new();
    let mut value = 0u64;
    for &b in oid.iter().take(32) {
        value = value << 7 | u64::from(b & 0x7f);
        if value > u64::from(u32::MAX) {
            return "?".to_owned();
        }
        if b & 0x80 == 0 {
            if out.is_empty() {
                let first = (value / 40).min(2);
                out.push(first.to_string());
                value -= first * 40;
            }
            out.push(value.to_string());
            value = 0;
        }
    }
    out.join(".")
}

/// Reads the certificates of the signers in a version 1 signature, the
/// `.RSA`, `.DSA` or `.EC` file in `META-INF`.
pub fn pkcs7(data: &[u8]) -> Result<Vec<Certificate>> {
    let mut r = Reader::new(data);
    let mut info = expect(&mut r, SEQUENCE)?.body;
    expect(&mut info, OID)?;
    let mut signed = expect(&mut expect(&mut info, 0xa0)?.body, SEQUENCE)?.body;
    expect(&mut signed, INTEGER)?;
    expect(&mut signed, SET)?;
    expect(&mut signed, SEQUENCE)?;
    let mut all = Vec::new();
    let mut wanted = Vec::new();
    while !signed.is_empty() {
        let mut part = element(&mut signed)?;
        match part.tag {
            0xa0 => {
                while !part.body.is_empty() && all.len() < MAX_ITEMS {
                    all.push(element(&mut part.body)?.whole);
                }
            }
            SET => {
                while !part.body.is_empty() && wanted.len() < MAX_ITEMS {
                    let mut signer = expect(&mut part.body, SEQUENCE)?.body;
                    expect(&mut signer, INTEGER)?;
                    let mut id = expect(&mut signer, SEQUENCE)?.body;
                    let issuer = expect(&mut id, SEQUENCE)?.whole.bytes();
                    let serial = expect(&mut id, INTEGER)?.body.bytes();
                    wanted.push((serial, issuer));
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for id in wanted {
        for c in &all {
            if identity(c)? == id {
                out.push(certificate(c)?);
                break;
            }
        }
    }
    if out.is_empty() {
        return Err(Error::malformed(0, "no certificate for any signer"));
    }
    Ok(out)
}
