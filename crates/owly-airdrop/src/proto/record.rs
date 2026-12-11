//! Apple ID validation records (§7, ID-1–ID-3): verifying a sender's
//! `SenderRecordData` and matching it against the receiver owner's own
//! phone numbers and email addresses, for Contacts Only and for accepting
//! the owner's own devices without a prompt (ASK-6).
//!
//! A record is a CMS SignedData blob. Its signer certificate chains to
//! [`APPLE_ROOT_CA`] through an intermediate the record carries, and its
//! content is an XML property list holding SHA-256 hashes of the account's
//! verified identifiers. Nothing here reads a clock: the caller passes the
//! time to check certificate validity at.
//!
//! The record isn't bound to the TLS connection that carries it (whether it
//! binds to the client certificate is an open question, TLS-3), so a peer
//! that has seen a record, as any receiver the owner's phone discovers
//! does, could present it again. Matching a record proves the sender holds
//! one of the owner's records, not that it is the owner's device.

use std::fmt;

use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::asn1::{ObjectIdentifier, OctetString};
use x509_cert::der::{Decode, Encode};

use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};

/// Apple Root CA (2006, RSA 2048), DER. SHA-256 fingerprint
/// `B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024`.
pub const APPLE_ROOT_CA: &[u8] = include_bytes!("../../certs/apple-root-ca.cer");

/// The extension Apple puts on the certificates that sign validation
/// records. The intermediate also issues certificates to developers (Apple
/// Pay merchant identities, for one), so a chain to the root isn't enough.
pub const RECORD_SIGNING_MARKER: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113635.100.6.25");

/// The common name every record signer's has, before its number.
pub const RECORD_SIGNER_PREFIX: &str = "AppleIDValidationRecordSigning";

const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const SHA1_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
const SHA256_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// Most certificates between the signer and a root.
const MAX_CHAIN: usize = 4;

/// Why a record wasn't accepted. A record that verifies but names none of
/// the owner's identifiers isn't an error: see [`Record::matches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not DER CMS SignedData of the expected shape.
    Malformed(&'static str),
    /// A digest or signature algorithm this doesn't verify, by OID.
    UnknownAlgorithm(String),
    /// A signature didn't verify: the record or a certificate was altered,
    /// or signed by a key other than the one it names.
    BadSignature(&'static str),
    /// The chain doesn't reach a trust anchor, or its signer isn't one of
    /// Apple's record signers.
    Untrusted(&'static str),
    /// A certificate in the chain isn't valid at the time given.
    Expired,
    /// The signed content isn't a property list this understands.
    Payload(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed record: {why}"),
            Error::UnknownAlgorithm(oid) => write!(f, "unknown algorithm {oid}"),
            Error::BadSignature(what) => write!(f, "bad signature on the {what}"),
            Error::Untrusted(why) => write!(f, "untrusted record: {why}"),
            Error::Expired => f.write_str("a certificate in the record's chain isn't valid now"),
            Error::Payload(why) => write!(f, "record content: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// Who records are checked against: the roots a chain must end at, and
/// what the signer must carry.
#[derive(Clone)]
pub struct Anchors {
    roots: Vec<Certificate>,
    marker: Option<ObjectIdentifier>,
    signer_prefix: Option<String>,
}

impl Anchors {
    /// Apple's: [`APPLE_ROOT_CA`], [`RECORD_SIGNING_MARKER`] and
    /// [`RECORD_SIGNER_PREFIX`].
    pub fn apple() -> Self {
        Anchors {
            roots: vec![Certificate::from_der(APPLE_ROOT_CA).expect("Apple Root CA parses")],
            marker: Some(RECORD_SIGNING_MARKER),
            signer_prefix: Some(RECORD_SIGNER_PREFIX.into()),
        }
    }

    /// Other roots, DER, with the signer's extension and common name
    /// prefix to require, if any. For tests and other deployments.
    pub fn new(
        roots: &[&[u8]],
        marker: Option<ObjectIdentifier>,
        signer_prefix: Option<&str>,
    ) -> Result<Self, Error> {
        let roots = roots
            .iter()
            .map(|r| Certificate::from_der(r).map_err(|_| Error::Malformed("root certificate")))
            .collect::<Result<_, _>>()?;
        Ok(Anchors {
            roots,
            marker,
            signer_prefix: signer_prefix.map(Into::into),
        })
    }
}

impl fmt::Debug for Anchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Anchors")
            .field("roots", &self.roots.len())
            .field("marker", &self.marker)
            .field("signer_prefix", &self.signer_prefix)
            .finish()
    }
}

/// A record that verified. The hashes are SHA-256 of each identifier as
/// [`identifier_hash`] normalizes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The content's `Version`, kept even when it's one this doesn't know.
    pub version: Option<i64>,
    pub email_hashes: Vec<[u8; 32]>,
    pub phone_hashes: Vec<[u8; 32]>,
    /// `ValidAsOf`, as the record writes it (ISO 8601).
    pub valid_as_of: Option<String>,
    /// `SuggestValidDuration`, in seconds.
    pub suggest_valid_duration: Option<i64>,
    /// The signer certificate's subject, such as
    /// `CN=AppleIDValidationRecordSigning05`.
    pub signer: String,
}

impl Record {
    /// Verifies `der` against `anchors` at `now` (Unix seconds) and reads
    /// its hashes (ID-1, ID-3).
    pub fn verify(bytes: &[u8], anchors: &Anchors, now: u64) -> Result<Record, Error> {
        // Apple's encoder writes BER: indefinite lengths, and the content
        // as a constructed OCTET STRING. What's signed (the attributes and
        // each certificate's TBS) is DER inside it either way.
        let der = ber_to_der(bytes)?;
        let info = ContentInfo::from_der(&der).map_err(|_| Error::Malformed("not CMS"))?;
        if info.content_type != ID_SIGNED_DATA {
            return Err(Error::Malformed("not SignedData"));
        }
        let signed: SignedData = info
            .content
            .decode_as()
            .map_err(|_| Error::Malformed("SignedData"))?;
        if signed.encap_content_info.econtent_type != ID_DATA {
            return Err(Error::Malformed("content isn't data"));
        }
        let content = signed
            .encap_content_info
            .econtent
            .as_ref()
            .ok_or(Error::Malformed("no content"))?
            .decode_as::<OctetString>()
            .map_err(|_| Error::Malformed("content isn't an OCTET STRING"))?;
        let content = content.as_bytes();

        let certs: Vec<&Certificate> = signed
            .certificates
            .as_ref()
            .map(|set| {
                set.0
                    .iter()
                    .filter_map(|c| match c {
                        cms::cert::CertificateChoices::Certificate(c) => Some(c),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut signers = signed.signer_infos.0.iter();
        let signer = signers.next().ok_or(Error::Malformed("no signer"))?;
        if signers.next().is_some() {
            return Err(Error::Malformed("more than one signer"));
        }
        let SignerIdentifier::IssuerAndSerialNumber(id) = &signer.sid else {
            return Err(Error::Malformed("signer named by key identifier"));
        };
        let leaf = *certs
            .iter()
            .find(|c| {
                c.tbs_certificate.issuer == id.issuer
                    && c.tbs_certificate.serial_number == id.serial_number
            })
            .ok_or(Error::Malformed("signer's certificate missing"))?;

        // The signature: over the signed attributes, which hold the
        // content's digest (RFC 5652 §5.4).
        let digest_alg = digest_algorithm(&signer.digest_alg.oid)?;
        let attrs = signer
            .signed_attrs
            .as_ref()
            .ok_or(Error::Malformed("no signed attributes"))?;
        let mut message_digest = None;
        for attr in attrs.iter() {
            if attr.oid == MESSAGE_DIGEST {
                let value = attr
                    .values
                    .iter()
                    .next()
                    .ok_or(Error::Malformed("empty messageDigest"))?;
                message_digest = Some(
                    value
                        .decode_as::<OctetString>()
                        .map_err(|_| Error::Malformed("messageDigest"))?,
                );
            } else if attr.oid == CONTENT_TYPE {
                let value = attr.values.iter().next();
                let ok = value
                    .and_then(|v| v.decode_as::<ObjectIdentifier>().ok())
                    .is_some_and(|t| t == ID_DATA);
                if !ok {
                    return Err(Error::Malformed("contentType attribute"));
                }
            }
        }
        let message_digest = message_digest.ok_or(Error::Malformed("no messageDigest"))?;
        if digest_alg.digest(content) != message_digest.as_bytes() {
            return Err(Error::BadSignature("content"));
        }
        let signed_attrs = attrs
            .to_der()
            .map_err(|_| Error::Malformed("signed attributes"))?;
        let sig_alg = signature_algorithm(
            &signer.signature_algorithm.oid,
            Some(&signer.digest_alg.oid),
        )?;
        verify(leaf, sig_alg, &signed_attrs, signer.signature.as_bytes())
            .map_err(|()| Error::BadSignature("record"))?;

        // The signer: Apple's record signer, chained to an anchor.
        if let Some(marker) = &anchors.marker {
            let has = leaf
                .tbs_certificate
                .extensions
                .iter()
                .flatten()
                .any(|e| e.extn_id == *marker);
            if !has {
                return Err(Error::Untrusted("signer isn't a record signer"));
            }
        }
        let subject = leaf.tbs_certificate.subject.to_string();
        if let Some(prefix) = &anchors.signer_prefix
            && !subject.contains(&format!("CN={prefix}"))
        {
            return Err(Error::Untrusted("signer isn't a record signer"));
        }
        chain(leaf, &certs, anchors, now)?;

        let mut record = parse_payload(content)?;
        record.signer = subject;
        Ok(record)
    }

    /// Whether the record names any of `owner`'s identifiers.
    pub fn matches(&self, owner: &Owner) -> bool {
        self.email_hashes
            .iter()
            .chain(&self.phone_hashes)
            .any(|h| owner.hashes.contains(h))
    }
}

/// The receiver owner's identifiers, hashed as records carry them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owner {
    hashes: Vec<[u8; 32]>,
}

impl Owner {
    /// Phone numbers, with their country code, and email addresses. Ones
    /// that normalize to nothing are skipped.
    pub fn new<S: AsRef<str>>(identifiers: &[S]) -> Self {
        Owner {
            hashes: identifiers
                .iter()
                .filter_map(|i| identifier_hash(i.as_ref()))
                .collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}

/// SHA-256 of an identifier as records hash it: an email address in lower
/// case, a phone number as its digits, country code first, with no `+`.
/// `None` for one with nothing left.
pub fn identifier_hash(identifier: &str) -> Option<[u8; 32]> {
    let identifier = identifier.trim();
    let normal = if identifier.contains('@') {
        identifier.to_lowercase()
    } else {
        identifier.chars().filter(char::is_ascii_digit).collect()
    };
    if normal.is_empty() {
        return None;
    }
    Some(Sha256::digest(normal.as_bytes()).into())
}

/// The digests records and their chains use. Apple signs records with
/// SHA-1, which is why it's here at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
}

impl Hash {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => Sha1::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    fn padding(self) -> Pkcs1v15Sign {
        match self {
            Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
            Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
        }
    }
}

fn digest_algorithm(oid: &ObjectIdentifier) -> Result<Hash, Error> {
    match *oid {
        SHA1 => Ok(Hash::Sha1),
        SHA256 => Ok(Hash::Sha256),
        _ => Err(Error::UnknownAlgorithm(oid.to_string())),
    }
}

/// The digest an RSA signature algorithm uses, or for `rsaEncryption`, the
/// signer's digest algorithm's.
fn signature_algorithm(
    oid: &ObjectIdentifier,
    digest: Option<&ObjectIdentifier>,
) -> Result<Hash, Error> {
    match (*oid, digest) {
        (RSA, Some(&SHA1)) | (SHA1_RSA, _) => Ok(Hash::Sha1),
        (RSA, Some(&SHA256)) | (SHA256_RSA, _) => Ok(Hash::Sha256),
        _ => Err(Error::UnknownAlgorithm(oid.to_string())),
    }
}

/// Smallest RSA key a record or chain may be signed with.
const MIN_RSA_BITS: usize = 2048;

/// Checks a PKCS #1 v1.5 `signature` over `message` with `issuer`'s key.
fn verify(issuer: &Certificate, hash: Hash, message: &[u8], signature: &[u8]) -> Result<(), ()> {
    let spki = &issuer.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != RSA {
        return Err(());
    }
    let key = RsaPublicKey::from_pkcs1_der(spki.subject_public_key.raw_bytes()).map_err(|_| ())?;
    if key.size() * 8 < MIN_RSA_BITS {
        return Err(());
    }
    key.verify(hash.padding(), &hash.digest(message), signature)
        .map_err(|_| ())
}

fn valid_at(cert: &Certificate, now: u64) -> bool {
    let v = &cert.tbs_certificate.validity;
    v.not_before.to_unix_duration().as_secs() <= now
        && now <= v.not_after.to_unix_duration().as_secs()
}

fn is_ca(cert: &Certificate) -> bool {
    use x509_cert::ext::pkix::BasicConstraints;
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == BASIC_CONSTRAINTS)
        .and_then(|e| BasicConstraints::from_der(e.extn_value.as_bytes()).ok())
        .is_some_and(|b| b.ca)
}

/// Walks from `leaf` up through `certs` until a certificate is issued by an
/// anchor, checking each signature and validity on the way.
fn chain(
    leaf: &Certificate,
    certs: &[&Certificate],
    anchors: &Anchors,
    now: u64,
) -> Result<(), Error> {
    let mut cert = leaf;
    for _ in 0..MAX_CHAIN {
        if !valid_at(cert, now) {
            return Err(Error::Expired);
        }
        let tbs = cert
            .tbs_certificate
            .to_der()
            .map_err(|_| Error::Malformed("certificate"))?;
        let alg = signature_algorithm(&cert.signature_algorithm.oid, None)?;
        let sig = cert
            .signature
            .as_bytes()
            .ok_or(Error::Malformed("certificate signature"))?;
        let issuer_name = &cert.tbs_certificate.issuer;
        if let Some(root) = anchors
            .roots
            .iter()
            .find(|r| r.tbs_certificate.subject == *issuer_name)
        {
            verify(root, alg, &tbs, sig).map_err(|()| Error::BadSignature("certificate chain"))?;
            if !valid_at(root, now) {
                return Err(Error::Expired);
            }
            return Ok(());
        }
        let issuer = *certs
            .iter()
            .find(|c| c.tbs_certificate.subject == *issuer_name && !std::ptr::eq(**c, cert))
            .ok_or(Error::Untrusted("chain doesn't reach a trusted root"))?;
        if !is_ca(issuer) {
            return Err(Error::Untrusted("issuer isn't a CA"));
        }
        verify(issuer, alg, &tbs, sig).map_err(|()| Error::BadSignature("certificate chain"))?;
        cert = issuer;
    }
    Err(Error::Untrusted("chain too long"))
}

/// The record's content: an XML property list, a dictionary at the top.
/// Only reached once the signature has verified, so it's Apple's; still
/// read without recursion or unbounded growth.
fn parse_payload(xml: &[u8]) -> Result<Record, Error> {
    let text = std::str::from_utf8(xml).map_err(|_| Error::Payload("not UTF-8"))?;
    let mut record = Record {
        version: None,
        email_hashes: Vec::new(),
        phone_hashes: Vec::new(),
        valid_as_of: None,
        suggest_valid_duration: None,
        signer: String::new(),
    };
    let mut tokens = Tokens { rest: text };
    // Skip to the top-level <dict>.
    loop {
        match tokens.next()? {
            Some(Token::Open("dict")) => break,
            Some(_) => continue,
            None => return Err(Error::Payload("no dictionary")),
        }
    }
    let mut depth = 0usize;
    let mut key: Option<String> = None;
    let mut array: Option<Vec<String>> = None;
    loop {
        let Some(token) = tokens.next()? else {
            return Err(Error::Payload("unterminated dictionary"));
        };
        match token {
            Token::Open("key") if depth == 0 => key = Some(tokens.text("key")?),
            Token::Open("array") if depth == 0 && array.is_none() => array = Some(Vec::new()),
            Token::Close("array") if depth == 0 => {
                let items = array.take().ok_or(Error::Payload("stray </array>"))?;
                let hashes = || items.iter().filter_map(|h| hex32(h)).collect::<Vec<_>>();
                match key.take().as_deref() {
                    Some("ValidatedEmailHashes") => record.email_hashes = hashes(),
                    Some("ValidatedPhoneHashes") => record.phone_hashes = hashes(),
                    _ => {}
                }
            }
            Token::Open(tag @ ("string" | "integer" | "date")) if depth == 0 => {
                let value = tokens.text(tag)?;
                if let Some(items) = &mut array {
                    items.push(value);
                    continue;
                }
                match (key.take().as_deref(), tag) {
                    (Some("Version"), "integer") => record.version = value.trim().parse().ok(),
                    (Some("SuggestValidDuration"), "integer") => {
                        record.suggest_valid_duration = value.trim().parse().ok();
                    }
                    (Some("ValidAsOf"), "date") => record.valid_as_of = Some(value),
                    _ => {}
                }
            }
            // Nested dictionaries and anything else: skipped, keeping count.
            Token::Open(_) => depth += 1,
            Token::Close("dict") if depth == 0 => return Ok(record),
            Token::Close(_) => depth = depth.saturating_sub(1),
            Token::Empty => {
                if array.is_none() && depth == 0 {
                    key = None;
                }
            }
        }
    }
}

enum Token<'a> {
    Open(&'a str),
    Close(&'a str),
    /// `<true/>`, `<false/>` and other empty elements.
    Empty,
}

struct Tokens<'a> {
    rest: &'a str,
}

impl<'a> Tokens<'a> {
    fn next(&mut self) -> Result<Option<Token<'a>>, Error> {
        loop {
            let Some(start) = self.rest.find('<') else {
                return Ok(None);
            };
            let after = &self.rest[start + 1..];
            let end = after.find('>').ok_or(Error::Payload("unterminated tag"))?;
            let tag = &after[..end];
            self.rest = &after[end + 1..];
            if tag.starts_with('?') || tag.starts_with('!') {
                continue;
            }
            if let Some(name) = tag.strip_prefix('/') {
                return Ok(Some(Token::Close(name.trim())));
            }
            if tag.ends_with('/') {
                return Ok(Some(Token::Empty));
            }
            let name = tag.split_whitespace().next().unwrap_or_default();
            return Ok(Some(Token::Open(name)));
        }
    }

    /// The text up to `</tag>`, with XML's five entities decoded.
    fn text(&mut self, tag: &str) -> Result<String, Error> {
        let close = format!("</{tag}>");
        let end = self
            .rest
            .find(&close)
            .ok_or(Error::Payload("unclosed element"))?;
        let raw = &self.rest[..end];
        self.rest = &self.rest[end + close.len()..];
        Ok(raw
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"))
    }
}

/// Deepest nesting [`ber_to_der`] follows.
const MAX_DEPTH: usize = 32;

/// Re-encodes BER as DER where the two differ in what CMS senders use:
/// indefinite lengths become definite, and constructed OCTET STRINGs
/// become primitive. Everything else is copied as it is.
fn ber_to_der(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut pos = 0;
    let out = ber_element(input, &mut pos, 0)?;
    if pos != input.len() {
        return Err(Error::Malformed("bytes after the record"));
    }
    Ok(out)
}

/// One element at `*pos`, re-encoded; `*pos` moves past it.
fn ber_element(input: &[u8], pos: &mut usize, depth: usize) -> Result<Vec<u8>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Malformed("nested too deep"));
    }
    let start = *pos;
    let first = *input.get(*pos).ok_or(Error::Malformed("truncated"))?;
    *pos += 1;
    if first & 0x1f == 0x1f {
        // High tag number: base-128 bytes, the last without the top bit.
        loop {
            let b = *input.get(*pos).ok_or(Error::Malformed("truncated tag"))?;
            *pos += 1;
            if b & 0x80 == 0 {
                break;
            }
            if *pos - start > 6 {
                return Err(Error::Malformed("tag too long"));
            }
        }
    }
    let tag = &input[start..*pos];
    let constructed = first & 0x20 != 0;
    let len_byte = *input
        .get(*pos)
        .ok_or(Error::Malformed("truncated length"))?;
    *pos += 1;
    let length = match len_byte {
        0x80 => None,
        b if b & 0x80 == 0 => Some(b as usize),
        b => {
            let n = (b & 0x7f) as usize;
            if n > 4 {
                return Err(Error::Malformed("length too long"));
            }
            let bytes = input
                .get(*pos..*pos + n)
                .ok_or(Error::Malformed("truncated length"))?;
            *pos += n;
            Some(bytes.iter().fold(0usize, |acc, &b| acc << 8 | b as usize))
        }
    };
    if !constructed {
        let n = length.ok_or(Error::Malformed("indefinite primitive"))?;
        let content = input
            .get(*pos..*pos + n)
            .ok_or(Error::Malformed("truncated content"))?;
        *pos += n;
        return Ok(der_tlv(tag, content));
    }
    let mut children = Vec::new();
    match length {
        Some(n) => {
            let end = pos
                .checked_add(n)
                .filter(|&e| e <= input.len())
                .ok_or(Error::Malformed("truncated content"))?;
            while *pos < end {
                children.push(ber_element(&input[..end], pos, depth + 1)?);
            }
        }
        None => loop {
            if input.get(*pos..*pos + 2) == Some(&[0, 0]) {
                *pos += 2;
                break;
            }
            if *pos >= input.len() {
                return Err(Error::Malformed("unterminated indefinite length"));
            }
            children.push(ber_element(input, pos, depth + 1)?);
        },
    }
    // A constructed OCTET STRING: its primitive pieces, joined.
    if first == 0x24 {
        let mut content = Vec::new();
        for child in &children {
            let (child_tag, child_content) = split_tlv(child);
            if child_tag != [0x04] {
                return Err(Error::Malformed("OCTET STRING piece"));
            }
            content.extend_from_slice(child_content);
        }
        return Ok(der_tlv(&[0x04], &content));
    }
    Ok(der_tlv(tag, &children.concat()))
}

fn der_tlv(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// A DER element [`der_tlv`] wrote: its tag and its content.
fn split_tlv(der: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 1;
    if der[0] & 0x1f == 0x1f {
        while der[i] & 0x80 != 0 {
            i += 1;
        }
        i += 1;
    }
    let tag = &der[..i];
    let len = der[i];
    let start = if len & 0x80 == 0 {
        i + 1
    } else {
        i + 1 + (len & 0x7f) as usize
    };
    (tag, &der[start..])
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_normalize_as_records_hash_them() {
        let hex = |h: [u8; 32]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let phone = identifier_hash("+1 (555) 555-0100").unwrap();
        assert_eq!(phone, identifier_hash("15555550100").unwrap());
        assert_eq!(hex(phone), hex(Sha256::digest(b"15555550100").into()));
        assert_eq!(
            identifier_hash(" Alice@Example.COM "),
            identifier_hash("alice@example.com")
        );
        assert_eq!(identifier_hash("  "), None);
        assert_eq!(identifier_hash("no digits"), None);
    }

    #[test]
    fn the_payload_gives_its_hashes_and_keeps_unknown_keys_out() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Version</key><integer>2</integer>
	<key>Nested</key><dict><key>ValidatedPhoneHashes</key><array><string>{a}</string></array></dict>
	<key>Flag</key><true/>
	<key>SuggestValidDuration</key><integer>2592000</integer>
	<key>ValidAsOf</key><date>2026-12-07T16:36:49Z</date>
	<key>ValidatedEmailHashes</key><array><string>{a}</string><string>not hex</string></array>
	<key>ValidatedPhoneHashes</key><array><string>{b}</string></array>
</dict>
</plist>"#
        );
        let r = parse_payload(xml.as_bytes()).unwrap();
        assert_eq!(r.version, Some(2));
        assert_eq!(r.suggest_valid_duration, Some(2_592_000));
        assert_eq!(r.valid_as_of.as_deref(), Some("2026-12-07T16:36:49Z"));
        assert_eq!(r.email_hashes, vec![[0xaa; 32]]);
        assert_eq!(r.phone_hashes, vec![[0xbb; 32]]);
        assert!(parse_payload(b"<plist><array/></plist>").is_err());
        assert!(parse_payload(b"<dict><key>Version</key>").is_err());
    }

    #[test]
    fn a_record_matches_only_its_owners_identifiers() {
        let record = Record {
            version: Some(2),
            email_hashes: vec![identifier_hash("alice@example.com").unwrap()],
            phone_hashes: vec![identifier_hash("15555550100").unwrap()],
            valid_as_of: None,
            suggest_valid_duration: None,
            signer: String::new(),
        };
        assert!(record.matches(&Owner::new(&["+1 555 555 0100"])));
        assert!(record.matches(&Owner::new(&["ALICE@example.com", "x"])));
        assert!(!record.matches(&Owner::new(&["bob@example.com", "+44 20 7946 0000"])));
        assert!(!record.matches(&Owner::default()));
    }

    #[test]
    fn garbage_isnt_a_record() {
        let anchors = Anchors::apple();
        assert_eq!(
            Record::verify(b"\x30\x03\x02\x01\x00", &anchors, 0),
            Err(Error::Malformed("not CMS"))
        );
        assert!(Record::verify(&[], &anchors, 0).is_err());
    }
}
