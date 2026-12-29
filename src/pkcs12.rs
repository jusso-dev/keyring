//! Just enough PKCS #12 (`.pfx`) reading to check a file before upload:
//! is it a PFX at all, does it hold a private key, and which certificates
//! are stored without encryption.
//!
//! Nothing is decrypted. Most tools encrypt the certificate part of a PFX
//! with the password, so for those Key Vault does the full check on import.
//! A full PKCS #12 crate would add about 44 crates, some pre-release, for a
//! preview, so we read the outer structure by hand instead.

/// DER tag and value, borrowed from the input.
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
}

/// Read one TLV from the front of `input`, returning it and the rest.
pub(crate) fn read_tlv(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((
        Tlv {
            tag,
            value: &rest[..len],
        },
        &rest[len..],
    ))
}

/// Every TLV inside a constructed value.
pub(crate) fn children(mut input: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (tlv, rest) = read_tlv(input)?;
        out.push(tlv);
        input = rest;
    }
    Some(out)
}

const SEQUENCE: u8 = 0x30;
const OID: u8 = 0x06;
const OCTET_STRING: u8 = 0x04;
const INTEGER: u8 = 0x02;
const CONTEXT_0: u8 = 0xa0;

// DER-encoded OID bodies.
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01,
];
const OID_SHROUDED_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const OID_CERT_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
];
const OID_SAFE_CONTENTS_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x06,
];

/// Deepest `SafeContentsBag` nesting walked before treating the file as
/// unreadable so a crafted file can't overflow the stack.
const MAX_BAG_DEPTH: u8 = 8;

/// What we could tell about a PFX without the password.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PfxInfo {
    pub has_key: bool,
    /// Key or certificates are in a password-encrypted part we can't read.
    pub has_encrypted_part: bool,
    /// DER certificates stored without encryption.
    pub certs: Vec<Vec<u8>>,
}

/// True when `der` starts the way every PKCS #12 file does: an outer
/// SEQUENCE (definite or indefinite length) holding INTEGER 3. Some tools
/// write PFX files in BER, with indefinite lengths, which [`inspect`]
/// can't walk. Those are still worth sending to Key Vault.
pub(crate) fn looks_like_pfx(der: &[u8]) -> bool {
    let Some((&SEQUENCE, rest)) = der.split_first() else {
        return false;
    };
    let Some((&len, rest)) = rest.split_first() else {
        return false;
    };
    let rest = match len {
        0x80 => rest,
        l if l < 0x80 => rest,
        l => {
            let n = (l & 0x7f) as usize;
            if n > 4 || rest.len() < n {
                return false;
            }
            &rest[n..]
        }
    };
    rest.starts_with(&[INTEGER, 0x01, 0x03])
}

/// Inspect a PFX. `None` if it isn't one.
pub(crate) fn inspect(der: &[u8]) -> Option<PfxInfo> {
    let (pfx, rest) = read_tlv(der)?;
    if pfx.tag != SEQUENCE || !rest.is_empty() {
        return None;
    }
    let parts = children(pfx.value)?;
    // version INTEGER 3
    let version = parts.first().filter(|t| t.tag == INTEGER)?;
    if version.value != [3] {
        return None;
    }
    // authSafe ContentInfo { data, [0] OCTET STRING }
    let auth_safe = parts.get(1).filter(|t| t.tag == SEQUENCE)?;
    let ci = children(auth_safe.value)?;
    if ci.first()?.tag != OID || ci[0].value != OID_DATA {
        return None;
    }
    let inner = content_octets(ci.get(1)?)?;
    let (seq, trailing) = read_tlv(inner)?;
    if seq.tag != SEQUENCE || !trailing.is_empty() {
        return None;
    }
    let mut info = PfxInfo::default();
    for content_info in children(seq.value)? {
        if content_info.tag != SEQUENCE {
            return None;
        }
        let fields = children(content_info.value)?;
        let kind = fields.first().filter(|t| t.tag == OID)?;
        if kind.value == OID_ENCRYPTED_DATA {
            info.has_encrypted_part = true;
            continue;
        }
        if kind.value != OID_DATA {
            // SignedData or another wrapping we don't decode: fall back to
            // unreadable rather than guessing there is no key inside.
            return None;
        }
        let safe_contents = content_octets(fields.get(1)?)?;
        walk_safe_contents(safe_contents, &mut info, 0)?;
    }
    Some(info)
}

fn walk_safe_contents(der: &[u8], info: &mut PfxInfo, depth: u8) -> Option<()> {
    if depth > MAX_BAG_DEPTH {
        return None;
    }
    let (bags, trailing) = read_tlv(der)?;
    if bags.tag != SEQUENCE || !trailing.is_empty() {
        return None;
    }
    for bag in children(bags.value)? {
        if bag.tag != SEQUENCE {
            return None;
        }
        let bag_fields = children(bag.value)?;
        let bag_id = bag_fields.first().filter(|t| t.tag == OID)?;
        if bag_id.value == OID_KEY_BAG || bag_id.value == OID_SHROUDED_KEY_BAG {
            info.has_key = true;
        } else if bag_id.value == OID_CERT_BAG {
            if let Some(der) = bag_fields.get(1).and_then(cert_from_bag) {
                info.certs.push(der);
            }
        } else if bag_id.value == OID_SAFE_CONTENTS_BAG {
            let inner = bag_fields.get(1).filter(|t| t.tag == CONTEXT_0)?;
            walk_safe_contents(inner.value, info, depth + 1)?;
        }
    }
    Some(())
}

/// `[0] EXPLICIT OCTET STRING` content.
fn content_octets<'a>(t: &Tlv<'a>) -> Option<&'a [u8]> {
    if t.tag != CONTEXT_0 {
        return None;
    }
    let (octets, trailing) = read_tlv(t.value)?;
    (octets.tag == OCTET_STRING && trailing.is_empty()).then_some(octets.value)
}

/// `CertBag ::= SEQUENCE { certId OID, certValue [0] EXPLICIT OCTET STRING }`
fn cert_from_bag(value: &Tlv<'_>) -> Option<Vec<u8>> {
    if value.tag != CONTEXT_0 {
        return None;
    }
    let (cert_bag, _) = read_tlv(value.value)?;
    let fields = children(cert_bag.value)?;
    content_octets(fields.get(1)?).map(<[u8]>::to_vec)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_rng::Rng;

    const PFX_PLAIN: &[u8] = include_bytes!("../tests/fixtures/test-plain.pfx");
    const PFX_ENCRYPTED: &[u8] = include_bytes!("../tests/fixtures/test-encrypted.pfx");

    #[test]
    fn reads_unencrypted_certs() {
        let info = inspect(PFX_PLAIN).unwrap();
        assert!(info.has_key);
        assert_eq!(info.certs.len(), 1);
        let s = crate::x509::summarise(&info.certs[0]).unwrap();
        assert_eq!(s.subject, "CN=keyring.test");
    }

    #[test]
    fn spots_encrypted_parts() {
        let info = inspect(PFX_ENCRYPTED).unwrap();
        assert!(info.has_encrypted_part);
        assert!(info.certs.is_empty());
    }

    /// The plain test PFX re-written with an indefinite outer length, the
    /// way some older Windows and Java tools write it.
    pub(crate) fn ber_pfx() -> Vec<u8> {
        let (outer, _) = read_tlv(PFX_PLAIN).unwrap();
        let mut ber = vec![SEQUENCE, 0x80];
        ber.extend_from_slice(outer.value);
        ber.extend_from_slice(&[0x00, 0x00]);
        ber
    }

    #[test]
    fn ber_files_are_recognised_but_not_walked() {
        let ber = ber_pfx();
        assert!(inspect(&ber).is_none());
        assert!(looks_like_pfx(&ber));
        assert!(looks_like_pfx(PFX_PLAIN));
        assert!(!looks_like_pfx(b"hello"));
        assert!(!looks_like_pfx(&[0x30, 0x03, 0x02, 0x01, 0x01]));
        let pem_cert = crate::x509::pem_blocks(crate::x509::tests::TEST_CERT_PEM, "CERTIFICATE");
        assert!(!looks_like_pfx(&pem_cert[0]), "a certificate isn't a PFX");
    }

    /// A PFX signed with a public key wraps its contents in SignedData, not
    /// plain data. Keyring can't read inside, and doesn't guess.
    #[test]
    fn other_wrappings_are_not_read() {
        const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
        let r = &mut Rng(1);
        let contents = tlv(r, SEQUENCE, &[]);
        let contents = tlv(r, OCTET_STRING, &contents);
        let mut file = |kind: &[u8]| {
            let body = [vec![INTEGER, 1, 3], typed(r, kind, &contents)].concat();
            tlv(r, SEQUENCE, &body)
        };
        assert_eq!(inspect(&file(OID_DATA)), Some(PfxInfo::default()));
        let signed = file(SIGNED_DATA);
        assert_eq!(inspect(&signed), None);
        assert!(looks_like_pfx(&signed), "still worth sending to Key Vault");
    }

    /// Inner BER structures (constructed OCTET STRING, indefinite-length
    /// SafeContents) or non-Data ContentInfo inside AuthenticatedSafe must
    /// return None so callers fall back to `looks_like_pfx` instead of
    /// falsely reporting "no private key".
    #[test]
    fn inner_ber_and_unknown_content_info_return_none_not_keyless() {
        const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
        let r = &mut Rng(9);
        let wrap_safe = |r: &mut Rng, infos: Vec<u8>| {
            let safe = tlv(r, SEQUENCE, &infos);
            let safe = tlv(r, OCTET_STRING, &safe);
            let data = typed(r, OID_DATA, &safe);
            let body = [vec![INTEGER, 1, 3], data].concat();
            tlv(r, SEQUENCE, &body)
        };
        // 1. Inner BER constructed OCTET STRING (tag 0x24).
        let ber_octets = tlv(r, 0x24, &[]);
        let ci = typed(r, OID_DATA, &ber_octets);
        let file = wrap_safe(r, ci);
        assert_eq!(inspect(&file), None);
        assert!(looks_like_pfx(&file));

        // 2. Inner indefinite-length SafeContents SEQUENCE (0x30 0x80 0x00 0x00).
        let indef_bags = tlv(r, OCTET_STRING, &[SEQUENCE, 0x80, 0x00, 0x00]);
        let ci = typed(r, OID_DATA, &indef_bags);
        let file = wrap_safe(r, ci);
        assert_eq!(inspect(&file), None);
        assert!(looks_like_pfx(&file));

        // 3. Inner SignedData ContentInfo inside AuthenticatedSafe.
        let ci = typed(r, SIGNED_DATA, &[0x04, 0x00]);
        let file = wrap_safe(r, ci);
        assert_eq!(inspect(&file), None);
        assert!(looks_like_pfx(&file));
    }

    /// Nested SafeContentsBag (RFC 7292 §4.2.6) is walked for keys and certs,
    /// and excessive nesting returns None safely.
    #[test]
    fn safe_contents_bag_is_walked_with_bounded_depth() {
        const CERT_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
        let r = &mut Rng(11);
        let k_octets = tlv(r, OCTET_STRING, b"k");
        let key_bag = typed(r, OID_SHROUDED_KEY_BAG, &k_octets);
        let c_octets = tlv(r, OCTET_STRING, b"cert-der");
        let c_inner = typed(r, CERT_OID, &c_octets);
        let cert_bag = typed(r, OID_CERT_BAG, &c_inner);
        let inner_seq = tlv(r, SEQUENCE, &[key_bag, cert_bag].concat());
        let nested_bag = typed(r, OID_SAFE_CONTENTS_BAG, &inner_seq);
        let outer_bags = tlv(r, SEQUENCE, &nested_bag);
        let outer_octets = tlv(r, OCTET_STRING, &outer_bags);
        let outer_ci = typed(r, OID_DATA, &outer_octets);
        let safe = tlv(r, SEQUENCE, &outer_ci);
        let safe_octets = tlv(r, OCTET_STRING, &safe);
        let auth_safe = typed(r, OID_DATA, &safe_octets);
        let body = [vec![INTEGER, 1, 3], auth_safe].concat();
        let file = tlv(r, SEQUENCE, &body);
        let info = inspect(&file).expect("nested SafeContentsBag parsed");
        assert!(info.has_key);
        assert_eq!(info.certs, vec![b"cert-der".to_vec()]);

        // Deeper than MAX_BAG_DEPTH returns None rather than overflowing stack.
        let mut cur = tlv(r, SEQUENCE, &[]);
        for _ in 0..=MAX_BAG_DEPTH + 1 {
            let bag = typed(r, OID_SAFE_CONTENTS_BAG, &cur);
            cur = tlv(r, SEQUENCE, &bag);
        }
        let deep_octets = tlv(r, OCTET_STRING, &cur);
        let deep_ci = typed(r, OID_DATA, &deep_octets);
        let safe = tlv(r, SEQUENCE, &deep_ci);
        let safe_octets = tlv(r, OCTET_STRING, &safe);
        let auth_safe = typed(r, OID_DATA, &safe_octets);
        let body = [vec![INTEGER, 1, 3], auth_safe].concat();
        let deep = tlv(r, SEQUENCE, &body);
        assert_eq!(inspect(&deep), None);
        assert!(looks_like_pfx(&deep));
    }

    #[test]
    fn rejects_other_files() {
        assert!(inspect(b"").is_none());
        // Lengths that say more than is there, or are longer than any file.
        for not_one in [
            &b""[..],
            &[0x30],
            &[0x31, 0x03, 0x02, 0x01, 0x03],
            &[0x30, 0x82, 0x01],
            &[0x30, 0x85, 0, 0, 0, 0, 5, 0x02, 0x01, 0x03],
            &[0x30, 0x03, 0x02, 0x01, 0x04],
        ] {
            assert!(!looks_like_pfx(not_one), "{not_one:x?}");
        }
        assert!(looks_like_pfx(&[0x30, 0x84, 0, 0, 0, 3, 0x02, 0x01, 0x03]));
        assert!(inspect(b"-----BEGIN CERTIFICATE-----").is_none());
        assert!(inspect(&[0x30, 0x03, 0x02, 0x01, 0x01]).is_none());
        let pem_cert = crate::x509::pem_blocks(crate::x509::tests::TEST_CERT_PEM, "CERTIFICATE");
        assert!(
            inspect(&pem_cert[0]).is_none(),
            "a bare certificate isn't a PFX"
        );
        // Truncated input never panics.
        for n in 0..PFX_PLAIN.len().min(200) {
            let _ = inspect(&PFX_PLAIN[..n]);
        }
    }

    /// One TLV, its length written any way BER allows: short, or long with
    /// spare leading zeros.
    fn tlv(r: &mut Rng, tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let shortest = value
            .len()
            .to_be_bytes()
            .iter()
            .skip_while(|b| **b == 0)
            .count();
        if value.len() < 0x80 && r.next(3) > 0 {
            out.push(value.len() as u8);
        } else {
            let n = shortest.max(1) + r.next(5 - shortest.max(1));
            out.push(0x80 | n as u8);
            out.extend_from_slice(&(value.len() as u32).to_be_bytes()[4 - n..]);
        }
        out.extend_from_slice(value);
        out
    }

    /// `SEQUENCE { oid, [0] { inner } }`, the shape of every layer of a PFX.
    fn typed(r: &mut Rng, oid: &[u8], inner: &[u8]) -> Vec<u8> {
        let body = [tlv(r, OID, oid), tlv(r, CONTEXT_0, inner)].concat();
        tlv(r, SEQUENCE, &body)
    }

    /// Any PFX a tool could write, by its structure, is read back as what
    /// went into it: which parts are encrypted, whether there's a key, and
    /// every certificate in order.
    #[test]
    fn prop_a_generated_pfx_reads_back() {
        const CERT: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
        const CRL_BAG: &[u8] = &[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x04,
        ];
        for seed in 0..2_000 {
            let r = &mut Rng(seed);
            let mut want = PfxInfo::default();
            let mut infos = Vec::new();
            for _ in 0..r.next(4) {
                if r.next(3) == 0 {
                    want.has_encrypted_part = true;
                    let junk = r.bytes(40);
                    infos.extend(typed(r, OID_ENCRYPTED_DATA, &junk));
                    continue;
                }
                let mut bags = Vec::new();
                for _ in 0..r.next(4) {
                    let bytes = r.bytes(200);
                    let octets = tlv(r, OCTET_STRING, &bytes);
                    let bag = match r.next(4) {
                        0 => {
                            want.has_key = true;
                            typed(r, OID_KEY_BAG, &octets)
                        }
                        1 => {
                            want.has_key = true;
                            typed(r, OID_SHROUDED_KEY_BAG, &octets)
                        }
                        2 => {
                            want.certs.push(bytes);
                            let cert_bag = typed(r, CERT, &octets);
                            typed(r, OID_CERT_BAG, &cert_bag)
                        }
                        _ => typed(r, CRL_BAG, &octets),
                    };
                    bags.extend(bag);
                }
                let bags = tlv(r, SEQUENCE, &bags);
                let octets = tlv(r, OCTET_STRING, &bags);
                infos.extend(typed(r, OID_DATA, &octets));
            }
            let safe = tlv(r, SEQUENCE, &infos);
            let safe = tlv(r, OCTET_STRING, &safe);
            let mut body = vec![INTEGER, 1, 3];
            body.extend(typed(r, OID_DATA, &safe));
            if r.next(2) == 0 {
                // MacData, which says nothing about the contents.
                let mac = r.bytes(60);
                body.extend(tlv(r, SEQUENCE, &mac));
            }
            let file = tlv(r, SEQUENCE, &body);
            assert_eq!(inspect(&file).as_ref(), Some(&want), "seed {seed}");
            assert!(looks_like_pfx(&file), "seed {seed}");
            // One byte more or less and it isn't a whole file.
            assert!(inspect(&[&file[..], &[0]].concat()).is_none());
            assert!(inspect(&file[..file.len() - 1]).is_none());
        }
    }

    /// Damaged files of every kind: an answer or none, never a panic, and
    /// never a certificate that isn't in the file.
    #[test]
    fn prop_damaged_files_never_panic() {
        let ber = ber_pfx();
        for seed in 0..5_000 {
            let r = &mut Rng(seed);
            let good = r.pick(&[PFX_PLAIN, PFX_ENCRYPTED, &ber[..]]);
            let bad = r.damaged(good);
            let _ = looks_like_pfx(&bad);
            for cert in inspect(&bad).map(|i| i.certs).unwrap_or_default() {
                assert!(
                    cert.is_empty() || bad.windows(cert.len()).any(|w| w == cert),
                    "seed {seed}"
                );
                let _ = crate::x509::summarise(&cert);
            }
        }
    }
}
