//! Read the public parts of an X.509 certificate for display: subject,
//! issuer, validity, serial and SANs. Uses `x509-cert` (RustCrypto).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use x509_cert::Certificate;
use x509_cert::der::asn1::AnyRef;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Summary {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub sans: Vec<String>,
    pub self_signed: bool,
}

/// Summarise a DER certificate. `None` if it isn't one.
pub fn summarise(der: &[u8]) -> Option<Summary> {
    let cert = Certificate::from_der(der).ok()?;
    let tbs = cert.tbs_certificate();
    let v = tbs.validity();
    let mut sans = Vec::new();
    if let Some(exts) = tbs.extensions() {
        for ext in exts {
            if ext.extn_id == x509_cert::der::oid::db::rfc5280::ID_CE_SUBJECT_ALT_NAME {
                sans.extend(shown_names(ext.extn_value.as_bytes()));
            }
        }
    }
    let self_signed = tbs.subject() == tbs.issuer();
    let subject = crate::text::one_line(&tbs.subject().to_string());
    let issuer = crate::text::one_line(&tbs.issuer().to_string());
    Some(Summary {
        self_signed,
        subject,
        issuer,
        serial: tbs
            .serial_number()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect(),
        not_before: v.not_before.to_unix_duration().as_secs() as i64,
        not_after: v.not_after.to_unix_duration().as_secs() as i64,
        sans,
    })
}

/// Listed for a name of a kind Keyring can't read, so that a certificate
/// never seems to have fewer names than it does.
const UNREADABLE_NAME: &str = "a name of another kind";

/// Each name in a subject alternative name, read by itself: one that can't be
/// mustn't hide the rest.
fn shown_names(der: &[u8]) -> Vec<String> {
    let unreadable = || UNREADABLE_NAME.to_owned();
    let Ok(names) = Vec::<AnyRef<'_>>::from_der(der) else {
        return vec![unreadable()];
    };
    names
        .iter()
        .map(|name| {
            let name = GeneralName::from_der(&name.to_der().ok()?).ok()?;
            shown_name(&name)
        })
        .map(|shown| shown.unwrap_or_else(unreadable))
        .collect()
}

fn shown_name(name: &GeneralName) -> Option<String> {
    let raw = match name {
        GeneralName::DnsName(n) => n.to_string(),
        GeneralName::Rfc822Name(n) => n.to_string(),
        GeneralName::UniformResourceIdentifier(n) => n.to_string(),
        GeneralName::IpAddress(ip) => shown_ip(ip.as_bytes())?,
        GeneralName::DirectoryName(n) => n.to_string(),
        GeneralName::RegisteredId(id) => id.to_string(),
        // A person's sign-in name, on a smart card's certificate.
        GeneralName::OtherName(n) => n.value.decode_as::<String>().ok()?,
        _ => return None,
    };
    let cleaned = crate::text::one_line(&raw);
    (!cleaned.is_empty()).then_some(cleaned)
}

fn shown_ip(b: &[u8]) -> Option<String> {
    if let Ok(v4) = <[u8; 4]>::try_from(b) {
        return Some(std::net::Ipv4Addr::from(v4).to_string());
    }
    let v6 = <[u8; 16]>::try_from(b).ok()?;
    Some(std::net::Ipv6Addr::from(v6).to_string())
}

/// DER to PEM with 64-character lines.
pub fn to_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Every `-----BEGIN <label>-----` block in `pem`, decoded. A header that is
/// never closed is passed over, so a whole block after it still counts.
///
/// Looks for each END and back from there, so the text is read a fixed number
/// of times however many headers it has: anyone signed in can upload one.
pub fn pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some((block, after)) = rest.split_once(&end) {
        rest = after;
        let Some((_, body)) = block.rsplit_once(&begin) else {
            continue;
        };
        let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = STANDARD.decode(body) {
            out.push(der);
        }
    }
    out
}

/// The whole blocks of `labels` in `pem`, in their order, and nothing else:
/// Key Vault wants UNIX line ends and none of the text that OpenSSL writes
/// between them ("Bag Attributes").
/// <https://learn.microsoft.com/azure/key-vault/certificates/faq>
pub fn only_blocks(pem: &str, labels: &[&str]) -> Zeroizing<String> {
    // Never grown, so no copy of a key is left behind.
    let mut out = Zeroizing::new(String::with_capacity(pem.len() * 2 + 128));
    let mut rest = pem;
    while let Some((before, after)) = rest.split_once("-----END ") {
        // On from the label, not from what looks like the end of its line:
        // when the line is cut short, that is the start of the next block.
        rest = after;
        let Some((label, _)) = after.split_once("-----") else {
            break;
        };
        if !labels.contains(&label) {
            continue;
        }
        let begin = format!("-----BEGIN {label}-----");
        let Some((_, body)) = before.rsplit_once(&begin) else {
            continue;
        };
        out.push_str(&begin);
        for (i, c) in body.chars().filter(|c| !c.is_whitespace()).enumerate() {
            if i % 64 == 0 {
                out.push('\n');
            }
            out.push(c);
        }
        out.push_str("\n-----END ");
        out.push_str(label);
        out.push_str("-----\n");
    }
    out
}

/// The certificate's SubjectPublicKeyInfo, DER.
fn spki_der(cert_der: &[u8]) -> Option<Vec<u8>> {
    Certificate::from_der(cert_der)
        .ok()?
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .ok()
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// Split a SubjectPublicKeyInfo or PKCS #8 algorithm and key: the
/// algorithm OID and the bytes after it.
fn alg_oid<'a>(alg: &crate::pkcs12::Tlv<'a>) -> Option<&'a [u8]> {
    let parts = crate::pkcs12::children(alg.value)?;
    parts.first().filter(|t| t.tag == 0x06).map(|t| t.value)
}

/// Does the unencrypted PKCS #8 private key belong to this certificate?
/// `None` when Keyring can't tell (an unusual key type, or an EC key that
/// doesn't carry its public point). Only public values are compared.
pub fn key_matches(cert_der: &[u8], pkcs8_der: &[u8]) -> Option<bool> {
    use crate::pkcs12::{children, read_tlv};
    let spki = spki_der(cert_der)?;
    let (spki, _) = read_tlv(&spki)?;
    let spki = children(spki.value)?;
    let cert_alg = alg_oid(spki.first()?)?;
    let cert_key = spki.get(1).filter(|t| t.tag == 0x03)?.value.get(1..)?;

    let (info, _) = read_tlv(pkcs8_der)?;
    let info = children(info.value)?;
    let key_alg = alg_oid(info.get(1)?)?;
    let private = info.get(2).filter(|t| t.tag == 0x04)?.value;
    if key_alg != cert_alg {
        return Some(false);
    }
    let (private, _) = read_tlv(private)?;
    let private = children(private.value)?;
    if key_alg == OID_RSA {
        // RSAPrivateKey { version, n, e, ... } against RSAPublicKey { n, e }.
        let (public, _) = read_tlv(cert_key)?;
        let public = children(public.value)?;
        let (n, e) = (public.first()?.value, public.get(1)?.value);
        Some(private.get(1)?.value == n && private.get(2)?.value == e)
    } else if key_alg == OID_EC {
        // ECPrivateKey { version, d, [0] params, [1] public point }.
        let point = private.iter().find(|t| t.tag == 0xa1)?;
        let (bits, _) = read_tlv(point.value)?;
        Some(bits.value.get(1..)? == cert_key)
    } else {
        None
    }
}

/// Which of the certificates in a file is the one being uploaded: the one
/// that didn't issue any of the others. Returns its index and whether
/// Keyring is sure. Falls back to the first certificate.
pub fn pick_leaf(certs: &[Summary]) -> (usize, bool) {
    if certs.len() <= 1 {
        return (0, true);
    }
    let candidates: Vec<usize> = (0..certs.len())
        .filter(|&i| {
            !certs
                .iter()
                .enumerate()
                .any(|(j, other)| j != i && other.issuer == certs[i].subject)
        })
        .collect();
    match candidates.as_slice() {
        [only] => (*only, true),
        _ => (0, false),
    }
}

/// Result of ordering certificates in a bundle starting from the leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedChain {
    /// Indices into the input slice, leaf first, followed by its issuer chain,
    /// followed by any remaining certificates in their original order.
    pub order: Vec<usize>,
    /// Number of leading entries in `order` that belong to the leaf and its
    /// issuer chain (always at least 1 when `order` is non-empty). Any entries
    /// at `order[chain_len..]` did not chain from the leaf.
    pub chain_len: usize,
}

/// Order `certs` starting from `leaf`, following each certificate to its
/// issuer (`other.subject == cur.issuer`) until a self-signed root or the
/// end of the chain, then including any cross-signed alternate CA certificates
/// whose subject matches an issuer in that chain, and finally appending any
/// unrelated remaining certificates in their original order so nothing is
/// dropped.
///
/// When multiple unused certificates share the same subject (for example, a
/// cross-signed intermediate alongside the standard intermediate), prefer an
/// intermediate whose own issuer is also present in `certs` before falling
/// back to one whose issuer is missing or to a self-signed root.
pub fn order_chain_parts(certs: &[Summary], leaf: usize) -> OrderedChain {
    if certs.is_empty() {
        return OrderedChain {
            order: Vec::new(),
            chain_len: 0,
        };
    }
    let start = if leaf < certs.len() { leaf } else { 0 };
    let mut order = Vec::with_capacity(certs.len());
    let mut used = vec![false; certs.len()];
    let mut cur = start;
    order.push(cur);
    used[cur] = true;
    while !certs[cur].self_signed {
        let issuer = &certs[cur].issuer;
        let next = (0..certs.len())
            .filter(|&j| !used[j] && certs[j].subject == *issuer)
            .min_by_key(|&j| {
                if certs[j].self_signed {
                    2u8
                } else {
                    let chains_further = (0..certs.len())
                        .any(|k| k != j && !used[k] && certs[k].subject == certs[j].issuer);
                    u8::from(!chains_further)
                }
            });
        let Some(next) = next else {
            break;
        };
        order.push(next);
        used[next] = true;
        cur = next;
    }
    // Include cross-signed alternate CA certificates (e.g. a self-signed root
    // alongside its cross-signed version, or an alternate intermediate with the
    // same subject) and any issuers they chain to, so ordinary public CA
    // bundles are not flagged as containing unrelated certificates.
    // Self-signed leaves contribute no issuer, so a second self-signed leaf
    // with the same CN is still flagged as extra.
    let mut issuers: std::collections::HashSet<&str> = order
        .iter()
        .filter(|&&i| !certs[i].self_signed)
        .map(|&i| certs[i].issuer.as_str())
        .collect();
    loop {
        let mut added = false;
        for i in 0..certs.len() {
            if !used[i] && issuers.contains(certs[i].subject.as_str()) {
                order.push(i);
                used[i] = true;
                if !certs[i].self_signed {
                    issuers.insert(certs[i].issuer.as_str());
                }
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    let chain_len = order.len();
    for (i, &taken) in used.iter().enumerate() {
        if !taken {
            order.push(i);
        }
    }
    OrderedChain { order, chain_len }
}

/// Order `certs` starting from `leaf`, returning the ordered indices.
pub fn order_chain(certs: &[Summary], leaf: usize) -> Vec<usize> {
    order_chain_parts(certs, leaf).order
}

/// Re-encode a parsed certificate, to check DER round-trips. Only the
/// tests use it, to check their fixtures.
#[cfg(test)]
fn is_certificate(der: &[u8]) -> bool {
    Certificate::from_der(der)
        .and_then(|c| c.to_der())
        .is_ok_and(|again| again == der)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A small self-signed test certificate: CN=keyring.test, SAN
    /// DNS:keyring.test and DNS:www.keyring.test, valid 2026-01-01 to
    /// 2036-01-01. Made with openssl for these tests only; no key is kept.
    pub(crate) const TEST_CERT_PEM: &str = include_str!("../tests/fixtures/test-cert.pem");
    /// A certificate with every kind of name, and its EC key.
    const EC_BUNDLE_PEM: &str = include_str!("../tests/fixtures/test-ec-bundle.pem");

    #[test]
    fn summarises_a_certificate() {
        let der = &pem_blocks(TEST_CERT_PEM, "CERTIFICATE")[0];
        let s = summarise(der).unwrap();
        assert_eq!(s.subject, "CN=keyring.test");
        assert!(s.self_signed);
        assert_eq!(s.sans, vec!["keyring.test", "www.keyring.test"]);
        assert_eq!(crate::dates::iso_date(s.not_before), "2026-01-01");
        assert_eq!(crate::dates::iso_date(s.not_after), "2036-01-01");
        assert!(!s.serial.is_empty());
        assert!(is_certificate(der));
    }

    /// Every kind of name a certificate can have for itself is listed.
    #[test]
    fn every_kind_of_other_name_is_listed() {
        let der = &pem_blocks(EC_BUNDLE_PEM, "CERTIFICATE")[0];
        let s = summarise(der).unwrap();
        assert_eq!(s.subject, "CN=names.keyring.test,O=Example\\, Pty Ltd,C=AU");
        assert_eq!(
            s.sans,
            [
                "names.keyring.test",
                "*.keyring.test",
                "192.0.2.7",
                "2001:db8::1:0:7",
                "ops@keyring.test",
                "https://keyring.test/x?a=1",
                "1.2.3.4",
                "upn@keyring.test",
            ]
        );
    }

    /// One name that can't be read is said to be there, and hides no other.
    #[test]
    fn an_unreadable_name_hides_no_other() {
        let dns = [&[0x82, 9][..], b"a.example"].concat();
        for odd in [
            // An address of a length that no address has.
            &[0x87, 3, 192, 0, 2][..],
            // A DNS name with a byte that isn't ASCII.
            &[0x82, 2, b'a', 0xe9],
            // An X.400 address, and a kind that doesn't exist.
            &[0xa3, 2, 0x30, 0],
            &[0x8e, 1, 0],
        ] {
            for names in [[odd, &dns], [&dns, odd]] {
                let body = names.concat();
                let der = [&[0x30, body.len() as u8][..], &body].concat();
                let mut shown = shown_names(&der);
                shown.sort();
                assert_eq!(shown, [UNREADABLE_NAME, "a.example"], "{odd:?}");
            }
        }
        assert_eq!(shown_names(b"junk"), [UNREADABLE_NAME]);
        assert_eq!(shown_names(&[0x30, 0]), [""; 0]);
    }

    /// Read once for each of a hundred thousand headers, this would take hours.
    #[test]
    fn unclosed_pem_headers_dont_cost_a_reading_each() {
        let head = "-----BEGIN CERTIFICATE-----\n";
        let pem = format!("{}{TEST_CERT_PEM}", head.repeat(150_000));
        assert_eq!(
            pem_blocks(&pem, "CERTIFICATE"),
            pem_blocks(TEST_CERT_PEM, "CERTIFICATE")
        );
        let tail = "-----END CERTIFICATE-----\n".repeat(150_000);
        assert!(pem_blocks(&tail, "CERTIFICATE").is_empty());
        assert_eq!(pem_blocks(&format!("{tail}{pem}"), "CERTIFICATE").len(), 1);
    }

    #[test]
    fn only_the_blocks_asked_for_are_left() {
        let der: Vec<u8> = (0..200).collect();
        let (cert, key) = (
            to_pem("CERTIFICATE", &der),
            to_pem("PRIVATE KEY", &der[..90]),
        );
        let want = format!("{key}{cert}{cert}");
        let messy = format!(
            "Bag Attributes\n    localKeyID: 01\n{key}\nsubject=CN = a\n{cert}-----BEGIN CERTIFICATE-----\n{cert}{}",
            to_pem("CERTIFICATE REQUEST", &der)
        );
        let labels = ["CERTIFICATE", "PRIVATE KEY"];
        for text in [
            messy.clone(),
            messy.replace('\n', "\r\n"),
            messy.replace('\n', "  \n"),
        ] {
            assert_eq!(*only_blocks(&text, &labels), want);
        }
        assert_eq!(
            *only_blocks(&want, &labels),
            want,
            "a tidy one is left as it was"
        );
        assert_eq!(*only_blocks("-----END CERTIFICATE-----", &labels), "");
    }

    #[test]
    fn pem_round_trip() {
        let der = &pem_blocks(TEST_CERT_PEM, "CERTIFICATE")[0];
        let pem = to_pem("CERTIFICATE", der);
        assert_eq!(&pem_blocks(&pem, "CERTIFICATE")[0], der);
        assert!(pem.lines().all(|l| l.len() <= 64));
    }

    #[test]
    fn key_matching() {
        let bundle = include_str!("../tests/fixtures/test-bundle.pem");
        let cert = &pem_blocks(bundle, "CERTIFICATE")[0];
        let key = &pem_blocks(bundle, "PRIVATE KEY")[0];
        assert_eq!(key_matches(cert, key), Some(true));
        assert_eq!(key_matches(cert, b"not a key"), None);
        // Change a byte inside the modulus: same shape, a different key.
        let mut other = key.clone();
        other[100] ^= 0x01;
        assert_eq!(key_matches(cert, &other), Some(false));
        // Another kind of key altogether: PKCS #8 with id-ecPublicKey.
        let ec = [
            &[0x30, 0x13, 0x02, 0x01, 0x00, 0x30, 0x09, 0x06, 0x07][..],
            OID_EC,
            &[0x04, 0x03, 0x30, 0x01, 0x00],
        ]
        .concat();
        assert_eq!(key_matches(cert, &ec), Some(false));
    }

    #[test]
    fn ec_key_matching() {
        let cert = &pem_blocks(EC_BUNDLE_PEM, "CERTIFICATE")[0];
        let key = &pem_blocks(EC_BUNDLE_PEM, "PRIVATE KEY")[0];
        assert_eq!(key_matches(cert, key), Some(true));
        // The last byte is the end of the public point.
        let mut other = key.to_vec();
        *other.last_mut().unwrap() ^= 0x01;
        assert_eq!(key_matches(cert, &other), Some(false));
        let rsa = include_str!("../tests/fixtures/test-bundle.pem");
        let rsa = &pem_blocks(rsa, "PRIVATE KEY")[0];
        assert_eq!(key_matches(cert, rsa), Some(false));
        // The same key without its public point, which some tools leave out:
        // Keyring can't tell then.
        let (kind, private) = (&key[6..27], &key[31..68]);
        let bare = [
            &[0x30, 0x41, 0x02, 0x01, 0x00][..],
            kind,
            &[0x04, 0x27, 0x30, 0x25],
            private,
        ]
        .concat();
        assert_eq!(key_matches(cert, &bare), None);
    }

    #[test]
    fn picks_the_leaf_from_a_chain() {
        let s = |subject: &str, issuer: &str| Summary {
            subject: subject.into(),
            issuer: issuer.into(),
            ..Summary::default()
        };
        let root = s("CN=Root", "CN=Root");
        let ca = s("CN=CA", "CN=Root");
        let leaf = s("CN=app", "CN=CA");
        assert_eq!(
            pick_leaf(&[leaf.clone(), ca.clone(), root.clone()]),
            (0, true)
        );
        assert_eq!(
            pick_leaf(&[root.clone(), ca.clone(), leaf.clone()]),
            (2, true)
        );
        assert_eq!(pick_leaf(&[ca.clone(), leaf.clone()]), (1, true));
        assert_eq!(pick_leaf(std::slice::from_ref(&leaf)), (0, true));
        // Two unrelated certificates: not sure, so the first.
        assert_eq!(
            pick_leaf(&[s("CN=a", "CN=x"), s("CN=b", "CN=y")]),
            (0, false)
        );
    }

    #[test]
    fn order_chain_puts_leaf_then_issuers_first() {
        let s = |subject: &str, issuer: &str| Summary {
            self_signed: subject == issuer,
            subject: subject.into(),
            issuer: issuer.into(),
            ..Summary::default()
        };
        let root = s("CN=Root", "CN=Root");
        let inter = s("CN=Inter", "CN=Root");
        let leaf = s("CN=Leaf", "CN=Inter");
        let extra = s("CN=Extra", "CN=Other");
        // [Root, Inter, Leaf] -> [Leaf, Inter, Root]
        assert_eq!(
            order_chain(&[root.clone(), inter.clone(), leaf.clone()], 2),
            vec![2, 1, 0]
        );
        // [Extra, Root, Leaf, Inter] -> [Leaf, Inter, Root, Extra]
        assert_eq!(
            order_chain(&[extra, root, leaf, inter], 2),
            vec![2, 3, 1, 0]
        );
        // Empty input and out-of-bounds leaf are safe.
        assert_eq!(order_chain(&[], 0), Vec::<usize>::new());
        assert_eq!(order_chain(&[s("CN=Only", "CN=Only")], 9), vec![0]);
        // Cycle A -> B -> A terminates without looping and preserves every cert.
        assert_eq!(
            order_chain(&[s("CN=A", "CN=B"), s("CN=B", "CN=A")], 0),
            vec![0, 1]
        );
        // Cross-signed intermediate is preferred over self-signed root with same subject.
        let root_same = s("CN=CA", "CN=CA");
        let cross_same = s("CN=CA", "CN=OuterRoot");
        let leaf_ca = s("CN=Leaf", "CN=CA");
        assert_eq!(
            order_chain(&[root_same, cross_same, leaf_ca], 2),
            vec![2, 1, 0]
        );
        // When both a dead-end cross-signed intermediate and a chained intermediate
        // (whose issuer is present in the file) share a subject, prefer the one
        // that chains to its issuer in the file.
        let root_a = s("CN=RootA", "CN=RootA");
        let cross_inter = s("CN=Inter", "CN=OuterRoot");
        let good_inter = s("CN=Inter", "CN=RootA");
        let leaf_x = s("CN=Leaf", "CN=Inter");
        let parts = order_chain_parts(&[root_a, cross_inter, good_inter, leaf_x], 3);
        assert_eq!(parts.order, vec![3, 2, 0, 1]);
        assert_eq!(parts.chain_len, 4);
        assert_eq!(order_chain_parts(&[], 0).chain_len, 0);
        let self_only = order_chain_parts(&[s("CN=Self", "CN=Self"), s("CN=Extra", "CN=Other")], 0);
        assert_eq!(self_only.order, vec![0, 1]);
        assert_eq!(self_only.chain_len, 1);
    }

    /// Ordinary public CA cross-signed bundles carry both a cross-signed and a
    /// self-signed CA cert for the same issuer subject. Both belong to the
    /// leaf's issuer chain and must not trigger the unrelated-certificate
    /// warning, while genuinely unrelated certs and a second self-signed leaf
    /// still do.
    #[test]
    fn cross_signed_public_ca_alternates_are_part_of_chain_not_extra() {
        let s = |subject: &str, issuer: &str| Summary {
            self_signed: subject == issuer,
            subject: subject.into(),
            issuer: issuer.into(),
            ..Summary::default()
        };
        let leaf = s("CN=app.example", "CN=Inter R10");
        let inter = s("CN=Inter R10", "CN=ISRG Root X1");
        let cross_root = s("CN=ISRG Root X1", "CN=DST Root X3");
        let self_root = s("CN=ISRG Root X1", "CN=ISRG Root X1");
        let old_root = s("CN=DST Root X3", "CN=DST Root X3");
        let unrelated = s("CN=other.example", "CN=Other CA");

        // [Leaf, Inter, CrossRoot, SelfRoot]: all 4 belong to the chain.
        let p1 = order_chain_parts(
            &[
                leaf.clone(),
                inter.clone(),
                cross_root.clone(),
                self_root.clone(),
            ],
            0,
        );
        assert_eq!(p1.chain_len, 4);
        assert_eq!(p1.order[0], 0);
        assert_eq!(p1.order[1], 1);

        // With OldRoot also included, every cross-signed branch cert chains.
        let p2 = order_chain_parts(
            &[
                self_root.clone(),
                old_root.clone(),
                cross_root.clone(),
                inter.clone(),
                leaf.clone(),
            ],
            4,
        );
        assert_eq!(p2.chain_len, 5);
        assert_eq!(p2.order[0], 4);
        assert_eq!(p2.order[1], 3);

        // Adding a genuinely unrelated cert leaves only that cert past chain_len.
        let p3 = order_chain_parts(&[leaf, inter, cross_root, self_root, unrelated], 0);
        assert_eq!(p3.chain_len, 4);
        assert_eq!(p3.order[4], 4);

        // A second self-signed leaf with the same CN is still flagged as extra.
        let p4 = order_chain_parts(&[s("CN=Same", "CN=Same"), s("CN=Same", "CN=Same")], 0);
        assert_eq!(p4.chain_len, 1);
    }

    /// A certificate comes from Key Vault or an upload, so any bytes at all
    /// get an answer or none, never a panic, and one that isn't a
    /// certificate's key is never said to be.
    #[test]
    fn prop_damaged_certificates_and_keys_never_panic() {
        use crate::test_rng::Rng;
        let bundle = include_str!("../tests/fixtures/test-bundle.pem");
        let cert = &pem_blocks(bundle, "CERTIFICATE")[0];
        let key = &pem_blocks(bundle, "PRIVATE KEY")[0];
        for seed in 0..4_000 {
            let r = &mut Rng(seed);
            let bad = r.damaged(cert);
            if let Some(s) = summarise(&bad) {
                let _ = pick_leaf(&[s.clone(), s]);
            }
            let _ = key_matches(&bad, key);
            let bad = r.damaged(key);
            let _ = key_matches(cert, &bad);
            let _ = key_matches(&bad, cert);
        }
    }

    /// What is sent to Key Vault has every block the check before an upload
    /// found, however the file is damaged: a certificate whose last line is
    /// cut short once took the key after it away.
    #[test]
    fn prop_the_text_sent_has_every_block_that_was_found() {
        use crate::test_rng::Rng;
        const LABELS: [&str; 2] = ["CERTIFICATE", "PRIVATE KEY"];
        let same = |pem: &str| {
            let sent = only_blocks(pem, &LABELS);
            for l in LABELS {
                assert!(pem_blocks(pem, l) == pem_blocks(&sent, l), "{l}");
            }
        };
        let bundle = include_str!("../tests/fixtures/test-bundle.pem");
        same(&format!(
            "{TEST_CERT_PEM}-----BEGIN CERTIFICATE-----\nMAAA\n-----END CERTIFICATE----\n{bundle}"
        ));
        for seed in 0..4_000 {
            let bad = Rng(seed).damaged(bundle.as_bytes());
            same(&String::from_utf8_lossy(&bad));
        }
    }

    /// PEM text by its rules, with anything between the blocks, gives back
    /// every block in order.
    #[test]
    fn prop_pem_blocks_come_back_in_order() {
        use crate::test_rng::Rng;
        for seed in 0..2_000 {
            let r = &mut Rng(seed);
            let blocks: Vec<Vec<u8>> = (0..r.next(4)).map(|_| r.bytes(150)).collect();
            let mut pem = String::new();
            for b in &blocks {
                pem.push_str(&r.text(
                    &[
                        "\n",
                        "Bag Attributes",
                        " ",
                        "-----",
                        "subject=CN = x",
                        "BEGIN",
                    ],
                    4,
                ));
                pem.push('\n');
                let mut one = to_pem("CERTIFICATE", b);
                if r.next(2) == 0 {
                    one = one.replace('\n', "\r\n");
                }
                pem.push_str(&one);
                if r.next(3) == 0 {
                    pem.push_str(&to_pem("PRIVATE KEY", &r.bytes(40)));
                }
            }
            assert_eq!(
                pem_blocks(&pem, "CERTIFICATE"),
                blocks,
                "seed {seed}: {pem}"
            );
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(summarise(b"not a cert").is_none());
        assert!(pem_blocks("nothing here", "CERTIFICATE").is_empty());
        assert!(!is_certificate(b"\x30\x03\x02\x01\x00"));
    }

    #[test]
    fn bidi_and_control_chars_are_stripped_from_subject_issuer_and_sans() {
        // Patch the 12-byte UTF8String CN ("keyring.test") in TEST_CERT_PEM
        // with 12 bytes of UTF-8 holding a BiDi RLO (\u{202E}) and control
        // characters so all outer DER lengths remain exact.
        let mut bad_der = pem_blocks(TEST_CERT_PEM, "CERTIFICATE")[0].clone();
        let needle = b"\x0c\x0ckeyring.test";
        let hostile = b"\x0c\x0ca\xe2\x80\xae\r\n\x1b[31m!";
        assert_eq!(needle.len(), hostile.len());
        let mut patched = 0;
        for i in 0..=bad_der.len() - needle.len() {
            if &bad_der[i..i + needle.len()] == needle {
                bad_der[i..i + needle.len()].copy_from_slice(hostile);
                patched += 1;
            }
        }
        assert!(patched >= 2, "expected subject and issuer CNs patched");
        let s = summarise(&bad_der).expect("patched cert parses");
        assert!(s.self_signed);
        for field in [&s.subject, &s.issuer] {
            assert!(
                !field.chars().any(crate::reason::is_unsafe),
                "unsafe char survived in {field:?}"
            );
            assert!(field.contains("CN="), "{field:?}");
        }
        // Also check GeneralName::OtherName carrying BiDi / control characters.
        let mut raw_val = Vec::new();
        x509_cert::der::asn1::Utf8StringRef::new("upn\u{202E}evil@example.com")
            .unwrap()
            .encode_to_vec(&mut raw_val)
            .unwrap();
        let other_name = GeneralName::OtherName(x509_cert::ext::pkix::name::OtherName {
            type_id: x509_cert::der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.20.2.3"),
            value: x509_cert::der::Any::from_der(&raw_val).unwrap(),
        });
        let shown = shown_name(&other_name).unwrap();
        assert!(
            !shown.chars().any(crate::reason::is_unsafe),
            "unsafe char survived in SAN {shown:?}"
        );
    }
}
