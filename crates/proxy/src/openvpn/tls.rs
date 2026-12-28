use std::sync::Arc;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P256_SHA512_ASN1, ECDSA_P384_SHA256_ASN1,
    ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA512_ASN1, ECDSA_P521_SHA256_ASN1, ECDSA_P521_SHA384_ASN1,
    ECDSA_P521_SHA512_ASN1, ED25519, RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA384,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
    UnparsedPublicKey, VerificationAlgorithm,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use x509_parser::prelude::{SubjectPublicKeyInfo, X509Certificate, parse_x509_certificate};

use crate::ctx::BuildError;

/// mihomo checks the server certificate against the node's `ca` alone, with EKU serverAuth
/// and no host name: OpenVPN servers present certificates named for the server, not for the
/// address a profile dials.
///
/// rustls-webpki only accepts X.509 v3, but OpenVPN deployments in the wild (vpngate's
/// included) still present v1 server certificates, and often a v1 CA, which mihomo's Go
/// `crypto/x509` accepts. A chain holding a pre-v3 certificate therefore goes through
/// `verify_legacy_chain` instead: the checks Go makes that matter here (validity window,
/// issuer chain to a `ca` root, signature, EKU and key usage where present, basic
/// constraints on intermediates and on a v3 root), with no host name. An all-v3 chain
/// stays on webpki unless a legacy certificate is also present.
#[derive(Debug)]
struct CaOnly {
    inner: Option<Arc<WebPkiServerVerifier>>,
    roots: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for CaOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let legacy = std::iter::once(end_entity)
            .chain(intermediates)
            .chain(self.roots.iter())
            .any(|der| is_legacy(der.as_ref()));
        if !legacy && let Some(inner) = &self.inner {
            return match inner.verify_server_cert(end_entity, intermediates, name, ocsp, now) {
                Err(Error::InvalidCertificate(
                    CertificateError::NotValidForName
                    | CertificateError::NotValidForNameContext { .. },
                )) => Ok(ServerCertVerified::assertion()),
                other => other,
            };
        }
        verify_legacy_chain(end_entity, intermediates, &self.roots, now)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // The webpki verifier re-parses the leaf and would refuse a v1 one
        // here even after the chain check accepted it.
        if is_legacy(cert.as_ref()) {
            return verify_handshake_signature(message, cert, dss);
        }
        match &self.inner {
            Some(inner) => inner.verify_tls12_signature(message, cert, dss),
            None => rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            ),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if is_legacy(cert.as_ref()) {
            if !matches!(
                dss.scheme,
                SignatureScheme::RSA_PSS_SHA256
                    | SignatureScheme::RSA_PSS_SHA384
                    | SignatureScheme::RSA_PSS_SHA512
                    | SignatureScheme::ECDSA_NISTP256_SHA256
                    | SignatureScheme::ECDSA_NISTP384_SHA384
                    | SignatureScheme::ECDSA_NISTP521_SHA512
                    | SignatureScheme::ED25519
            ) {
                return Err(Error::PeerMisbehaved(
                    rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
                ));
            }
            return verify_handshake_signature(message, cert, dss);
        }
        match &self.inner {
            Some(inner) => inner.verify_tls13_signature(message, cert, dss),
            None => rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            ),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match &self.inner {
            Some(inner) => inner.supported_verify_schemes(),
            None => rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

/// A certificate webpki would refuse for its version alone: v1 or v2, or one that does
/// not parse as X.509 at all (the legacy path then refuses it with a parse error).
fn is_legacy(der: &[u8]) -> bool {
    match parse_x509_certificate(der) {
        Ok((rest, cert)) => !rest.is_empty() || cert.version().0 != 2,
        Err(_) => true,
    }
}

fn bad(what: &str) -> Error {
    Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::from(
        Box::<dyn std::error::Error + Send + Sync>::from(what.to_string()),
    ))))
}

fn parse<'a>(der: &'a [u8]) -> Result<X509Certificate<'a>, Error> {
    let (rest, cert) = parse_x509_certificate(der)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if !rest.is_empty() {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    Ok(cert)
}

/// Critical extensions the legacy path understands. Anything else critical (name
/// constraints above all) is refused rather than ignored.
const KNOWN_CRITICAL: [&str; 9] = [
    "2.5.29.15",         // key usage
    "2.5.29.17",         // subject alt name (no host name is checked, as in mihomo)
    "2.5.29.18",         // issuer alt name
    "2.5.29.19",         // basic constraints
    "2.5.29.14",         // subject key id
    "2.5.29.35",         // authority key id
    "2.5.29.37",         // extended key usage
    "2.5.29.31",         // CRL distribution points (revocation is not checked, as in mihomo)
    "1.3.6.1.5.5.7.1.1", // authority information access
];

fn check_common(cert: &X509Certificate<'_>, now: i64, leaf: bool, eku: bool) -> Result<(), Error> {
    if cert.version().0 > 2 {
        return Err(bad("unsupported certificate version"));
    }
    let validity = cert.validity();
    if now < validity.not_before.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    if now > validity.not_after.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    // Duplicate extensions and unknown critical ones are refused.
    cert.extensions_map()
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    for ext in cert.extensions() {
        let oid = ext.oid.to_id_string();
        // Name constraints bind whether or not they are marked critical, and
        // this path cannot evaluate them: refuse rather than ignore.
        if oid == "2.5.29.30" {
            return Err(bad("certificate name constraints are not supported"));
        }
        if ext.critical && !KNOWN_CRITICAL.contains(&oid.as_str()) {
            return Err(bad("unsupported critical certificate extension"));
        }
    }
    let tbs_sig = &cert.tbs_certificate.signature;
    let outer_sig = &cert.signature_algorithm;
    if tbs_sig.algorithm != outer_sig.algorithm
        || tbs_sig.parameters.as_ref().map(|params| params.data)
            != outer_sig.parameters.as_ref().map(|params| params.data)
    {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    // EKU, where present, must allow serverAuth (a v1 certificate has none, which Go
    // reads as any usage).
    if eku
        && let Some(eku) = cert
            .extended_key_usage()
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?
        && !eku.value.server_auth
        && !eku.value.any
    {
        return Err(bad(
            "certificate extended key usage does not allow serverAuth",
        ));
    }
    if leaf
        && let Some(bc) = cert
            .basic_constraints()
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?
        && bc.value.ca
    {
        return Err(bad("CA certificate used as server certificate"));
    }
    if leaf
        && let Some(ku) = cert
            .key_usage()
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?
        && !ku.value.digital_signature()
        && !ku.value.key_encipherment()
    {
        return Err(bad("certificate key usage does not allow TLS"));
    }
    Ok(())
}

fn check_issuer(cert: &X509Certificate<'_>, intermediates_below: u32) -> Result<(), Error> {
    // An intermediate must be a CA, as Go requires; a v1 intermediate has no basic
    // constraints and so cannot be one. The trust anchor itself is exempt: a v1 CA
    // has no extensions at all.
    let bc = cert
        .basic_constraints()
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    match bc {
        Some(bc) if bc.value.ca => {
            if let Some(path_len) = bc.value.path_len_constraint
                && intermediates_below > path_len
            {
                return Err(bad("certificate path length constraint exceeded"));
            }
        }
        _ => return Err(bad("intermediate certificate is not a CA")),
    }
    if let Some(ku) = cert
        .key_usage()
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?
        && !ku.value.key_cert_sign()
    {
        return Err(bad("intermediate key usage does not allow cert signing"));
    }
    Ok(())
}

/// A v3 trust anchor keeps its constraints: basicConstraints CA, path length
/// and keyCertSign where present. A pre-v3 root has no extensions to check.
fn check_root(cert: &X509Certificate<'_>, intermediates_below: u32) -> Result<(), Error> {
    if cert.version().0 == 2 {
        check_issuer(cert, intermediates_below)
    } else {
        Ok(())
    }
}

/// The RSA-PSS verification algorithm a certificate's parameters name. Only
/// SHA-256/384/512 with MGF1 of the same hash and a salt as long as the hash
/// (what Go's signer and OpenSSL's default produce); anything else, SHA-1
/// included, is refused. aws-lc also refuses issuer keys under 2048 bits here.
fn pss_algorithm(params: Option<&[u8]>) -> Result<&'static dyn VerificationAlgorithm, Error> {
    // RSASSA-PSS-params ::= SEQUENCE { [0] hashAlgorithm, [1] maskGenAlgorithm,
    // [2] saltLength, [3] trailerField }, each optional with SHA-1 defaults.
    fn read_len(data: &[u8], at: &mut usize) -> Result<usize, Error> {
        let first = *data.get(*at).ok_or_else(|| bad("bad RSA-PSS parameters"))?;
        *at += 1;
        if first < 0x80 {
            return Ok(usize::from(first));
        }
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 2 {
            return Err(bad("bad RSA-PSS parameters"));
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = len * 256
                + usize::from(*data.get(*at).ok_or_else(|| bad("bad RSA-PSS parameters"))?);
            *at += 1;
        }
        Ok(len)
    }
    fn read_tlv<'a>(data: &'a [u8], at: &mut usize) -> Result<(u8, &'a [u8]), Error> {
        let tag = *data.get(*at).ok_or_else(|| bad("bad RSA-PSS parameters"))?;
        *at += 1;
        let len = read_len(data, at)?;
        let end = at
            .checked_add(len)
            .ok_or_else(|| bad("bad RSA-PSS parameters"))?;
        let body = data
            .get(*at..end)
            .ok_or_else(|| bad("bad RSA-PSS parameters"))?;
        *at = end;
        Ok((tag, body))
    }
    // An AlgorithmIdentifier's OID bytes, for the hash and MGF1 inner hash.
    fn alg_oid(body: &[u8]) -> Result<&[u8], Error> {
        let mut at = 0;
        let (tag, oid) = read_tlv(body, &mut at)?;
        if tag != 0x06 {
            return Err(bad("bad RSA-PSS parameters"));
        }
        Ok(oid)
    }
    // x509-parser hands over the SEQUENCE content, without tag or length.
    let seq = params.ok_or_else(|| bad("RSA-PSS parameters are missing"))?;
    // sha256 / sha384 / sha512 algorithm OIDs, as DER content bytes.
    const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    const MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
    let mut hash: Option<&[u8]> = None;
    let mut mgf_seen = false;
    let mut salt: Option<usize> = None;
    let mut at = 0;
    while at < seq.len() {
        let (tag, field) = read_tlv(seq, &mut at)?;
        let mut inner = 0;
        let (inner_tag, body) = read_tlv(field, &mut inner)?;
        if inner != field.len() {
            return Err(bad("bad RSA-PSS parameters"));
        }
        match tag {
            0xa0 => {
                if inner_tag != 0x30 {
                    return Err(bad("bad RSA-PSS parameters"));
                }
                hash = Some(alg_oid(body)?);
            }
            0xa1 => {
                if inner_tag != 0x30 {
                    return Err(bad("bad RSA-PSS parameters"));
                }
                mgf_seen = true;
                // maskGenAlgorithm ::= AlgorithmIdentifier { id-mgf1, hashAlgorithm }
                let mut mgf_at = 0;
                let (oid_tag, mgf_oid) = read_tlv(body, &mut mgf_at)?;
                let (alg_tag, mgf_hash) = read_tlv(body, &mut mgf_at)?;
                if oid_tag != 0x06 || mgf_oid != MGF1 || alg_tag != 0x30 {
                    return Err(bad("unsupported RSA-PSS mask generation function"));
                }
                if Some(alg_oid(mgf_hash)?) != hash {
                    return Err(bad("RSA-PSS mask hash differs from signature hash"));
                }
            }
            0xa2 => {
                if inner_tag != 0x02
                    || body.is_empty()
                    || body.len() > 4
                    || body.first().is_some_and(|byte| byte & 0x80 != 0)
                {
                    return Err(bad("bad RSA-PSS parameters"));
                }
                salt = Some(
                    body.iter()
                        .fold(0usize, |acc, byte| acc * 256 + usize::from(*byte)),
                );
            }
            0xa3 => {
                if inner_tag != 0x02 || body != [1] {
                    return Err(bad("unsupported RSA-PSS trailer field"));
                }
            }
            _ => return Err(bad("bad RSA-PSS parameters")),
        }
    }
    if !mgf_seen {
        return Err(bad("RSA-PSS mask generation function is missing"));
    }
    match (hash, salt) {
        (Some(SHA256), Some(32)) => Ok(&RSA_PSS_2048_8192_SHA256),
        (Some(SHA384), Some(48)) => Ok(&RSA_PSS_2048_8192_SHA384),
        (Some(SHA512), Some(64)) => Ok(&RSA_PSS_2048_8192_SHA512),
        _ => Err(bad("unsupported RSA-PSS parameters")),
    }
}

/// Verify `cert`'s signature with the issuer's public key. Only the algorithms Go
/// accepts by default: RSA PKCS#1 v1.5 with SHA-256/384/512 (1024-bit issuer keys
/// included, as Go allows), ECDSA with SHA-256/384/512, and Ed25519. SHA-1 and MD5
/// signatures are refused, as Go refuses them.
fn verify_signature(
    cert: &X509Certificate<'_>,
    issuer: &SubjectPublicKeyInfo<'_>,
) -> Result<(), Error> {
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let key_oid = issuer.algorithm.algorithm.to_id_string();
    let key = issuer.subject_public_key.data.as_ref();
    let algorithm: &dyn VerificationAlgorithm = match (sig_oid.as_str(), key_oid.as_str()) {
        // sha256WithRSAEncryption / sha512WithRSAEncryption
        ("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1") => {
            &RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY
        }
        ("1.2.840.113549.1.1.13", "1.2.840.113549.1.1.1") => {
            &RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY
        }
        // sha384WithRSAEncryption: aws-lc has no 1024-bit variant, so a 1024-bit
        // issuer signing with SHA-384 is refused here where Go would accept it.
        ("1.2.840.113549.1.1.12", "1.2.840.113549.1.1.1") => &RSA_PKCS1_2048_8192_SHA384,
        // ecdsa-with-SHA256/384/512, by issuer curve (the parameters hold the curve OID)
        (
            "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4",
            "1.2.840.10045.2.1",
        ) => {
            let curve = issuer
                .algorithm
                .parameters
                .as_ref()
                .map(|params| params.data);
            match (curve, sig_oid.as_str()) {
                // prime256v1
                (Some([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]), "1.2.840.10045.4.3.2") => {
                    &ECDSA_P256_SHA256_ASN1
                }
                (Some([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]), "1.2.840.10045.4.3.3") => {
                    &ECDSA_P256_SHA384_ASN1
                }
                (Some([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]), _) => {
                    &ECDSA_P256_SHA512_ASN1
                }
                // secp384r1
                (Some([0x2b, 0x81, 0x04, 0x00, 0x22]), "1.2.840.10045.4.3.2") => {
                    &ECDSA_P384_SHA256_ASN1
                }
                (Some([0x2b, 0x81, 0x04, 0x00, 0x22]), "1.2.840.10045.4.3.3") => {
                    &ECDSA_P384_SHA384_ASN1
                }
                (Some([0x2b, 0x81, 0x04, 0x00, 0x22]), _) => &ECDSA_P384_SHA512_ASN1,
                // secp521r1
                (Some([0x2b, 0x81, 0x04, 0x00, 0x23]), "1.2.840.10045.4.3.2") => {
                    &ECDSA_P521_SHA256_ASN1
                }
                (Some([0x2b, 0x81, 0x04, 0x00, 0x23]), "1.2.840.10045.4.3.3") => {
                    &ECDSA_P521_SHA384_ASN1
                }
                (Some([0x2b, 0x81, 0x04, 0x00, 0x23]), _) => &ECDSA_P521_SHA512_ASN1,
                _ => return Err(bad("unsupported issuer curve")),
            }
        }
        // id-RSASSA-PSS with an RSA issuer key; parameters pick the hash.
        ("1.2.840.113549.1.1.10", "1.2.840.113549.1.1.1") => {
            pss_algorithm(cert.signature_algorithm.parameters.as_ref().map(|p| p.data))?
        }
        ("1.3.101.112", "1.3.101.112") => &ED25519,
        _ => return Err(bad("unsupported certificate signature algorithm")),
    };
    if cert.signature_value.unused_bits != 0 || issuer.subject_public_key.unused_bits != 0 {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    UnparsedPublicKey::new(algorithm, key)
        .verify(
            cert.tbs_certificate.as_ref(),
            cert.signature_value.data.as_ref(),
        )
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadSignature))
}

/// Verify a TLS handshake signature against a pre-v3 leaf's public key, by scheme.
fn verify_handshake_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let parsed = parse(cert.as_ref())?;
    let spki = parsed.public_key();
    let algorithm: &dyn VerificationAlgorithm = match dss.scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => &RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        SignatureScheme::RSA_PKCS1_SHA384 => &RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512 => &RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        SignatureScheme::RSA_PSS_SHA256 => &RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RSA_PSS_SHA384 => &RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RSA_PSS_SHA512 => &RSA_PSS_2048_8192_SHA512,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &ECDSA_P256_SHA256_ASN1,
        SignatureScheme::ECDSA_NISTP384_SHA384 => &ECDSA_P384_SHA384_ASN1,
        SignatureScheme::ECDSA_NISTP521_SHA512 => &ECDSA_P521_SHA512_ASN1,
        SignatureScheme::ED25519 => &ED25519,
        _ => {
            return Err(Error::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ));
        }
    };
    if spki.subject_public_key.unused_bits != 0 {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    UnparsedPublicKey::new(algorithm, spki.subject_public_key.data.as_ref())
        .verify(message, dss.signature())
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadSignature))
}

pub(super) fn verify_legacy_chain(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    roots: &[CertificateDer<'static>],
    now: UnixTime,
) -> Result<(), Error> {
    let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    let leaf = parse(end_entity.as_ref())?;
    check_common(&leaf, now, true, true)?;
    let inters: Vec<X509Certificate<'_>> = intermediates
        .iter()
        .map(|der| parse(der.as_ref()))
        .collect::<Result<_, _>>()?;
    let root_certs: Vec<X509Certificate<'_>> = roots
        .iter()
        .filter_map(|der| parse(der.as_ref()).ok())
        .collect();
    if root_certs.is_empty() {
        return Err(bad("no usable CA certificate"));
    }
    // Depth-first chain building: leaf, then intermediates in any order, ending at a
    // root from the node's `ca`. Each intermediate is used at most once. The search
    // is budgeted like Go's (maxChainSignatureChecks): a server sending many
    // same-subject intermediates must not turn chain building into factorial
    // signature checks on a worker.
    fn build(
        current: &X509Certificate<'_>,
        inters: &[X509Certificate<'_>],
        used: &mut Vec<bool>,
        roots: &[X509Certificate<'_>],
        now: i64,
        below: u32,
        budget: &mut u32,
    ) -> Result<(), Error> {
        if below > 10 {
            return Err(bad("certificate chain is too long"));
        }
        let mut last_err = bad("certificate chain does not lead to the configured CA");
        for root in roots {
            if current.issuer() == root.subject() {
                if *budget == 0 {
                    return Err(bad("certificate chain search budget exceeded"));
                }
                *budget -= 1;
                match check_common(root, now, false, true)
                    .and_then(|()| check_root(root, below))
                    .and_then(|()| verify_signature(current, root.public_key()))
                {
                    Ok(()) => return Ok(()),
                    Err(err) => last_err = err,
                }
            }
        }
        for (index, inter) in inters.iter().enumerate() {
            if used.get(index).copied().unwrap_or(true) || current.issuer() != inter.subject() {
                continue;
            }
            if *budget == 0 {
                return Err(bad("certificate chain search budget exceeded"));
            }
            *budget -= 1;
            let step = check_common(inter, now, false, true)
                .and_then(|()| check_issuer(inter, below))
                .and_then(|()| verify_signature(current, inter.public_key()));
            match step {
                Ok(()) => {
                    if let Some(slot) = used.get_mut(index) {
                        *slot = true;
                    }
                    let deeper = build(inter, inters, used, roots, now, below + 1, budget);
                    if let Some(slot) = used.get_mut(index) {
                        *slot = false;
                    }
                    match deeper {
                        Ok(()) => return Ok(()),
                        Err(err) => last_err = err,
                    }
                }
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }
    let mut used = vec![false; inters.len()];
    let mut budget = 100;
    build(&leaf, &inters, &mut used, &root_certs, now, 0, &mut budget)
}

fn invalid(what: &str, err: impl std::fmt::Display) -> BuildError {
    BuildError::invalid(format!("openvpn {what}: {err}"))
}

/// The TLS client mihomo builds per epoch, built once: TLS 1.2 and 1.3, no SNI, no session
/// resumption, the CA-only check, and the client certificate when the node has one.
pub(super) fn config(
    ca: &str,
    cert: &str,
    key: &str,
) -> Result<Arc<rustls::ClientConfig>, BuildError> {
    let roots: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| invalid("ca certificate", e))?;
    if roots.is_empty() || roots.iter().all(|der| parse(der.as_ref()).is_err()) {
        return Err(BuildError::invalid("parse openvpn ca certificate"));
    }
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(roots.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // A v1 CA cannot enter the webpki store; the legacy path still anchors on it.
    let inner = if added > 0 {
        Some(
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider.clone())
                .build()
                .map_err(|e| invalid("ca", e))?,
        )
    } else {
        None
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| invalid("TLS", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaOnly { inner, roots }));
    let mut config = if cert.trim().is_empty() {
        builder.with_no_client_auth()
    } else {
        let chain = CertificateDer::pem_slice_iter(cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| invalid("client certificate", e))?;
        let key =
            PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| invalid("client key", e))?;
        if chain.first().is_some_and(|leaf| is_legacy(leaf.as_ref())) {
            // rustls's keys_match re-parses the leaf as v3 and refuses a v1
            // client certificate; compare the SPKI ourselves instead.
            let leaf = chain
                .first()
                .ok_or_else(|| BuildError::invalid("openvpn client certificate is empty"))?;
            let parsed = parse(leaf.as_ref())
                .map_err(|_| BuildError::invalid("parse openvpn client certificate"))?;
            let signing = provider
                .key_provider
                .load_private_key(key)
                .map_err(|e| invalid("client key", e))?;
            let key_spki = signing
                .public_key()
                .ok_or_else(|| BuildError::invalid("openvpn client key has no public key"))?;
            if key_spki.as_ref() != parsed.public_key().raw {
                return Err(BuildError::invalid(
                    "openvpn client certificate/key do not match",
                ));
            }
            let certified = rustls::sign::CertifiedKey::new(chain, signing);
            builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                certified,
            )))
        } else {
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| invalid("client certificate/key", e))?
        }
    };
    config.enable_sni = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}
