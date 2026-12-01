use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use pem::{parse as pem_parse, parse_many as pem_parse_many, encode as pem_encode, Pem};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Ia5String, KeyPair, SanType,
    PKCS_ED25519, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256,
};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use sha2::{Sha256, Digest};
use time::OffsetDateTime;

use crate::error::{AppError, Result};
use crate::vault::types::{CertEntry, KeyAlgorithm};

pub struct CertBuilder {
    pub alias: String,
    pub algorithm: KeyAlgorithm,
    pub common_name: String,
    pub org: String,
    pub country: String,
    pub email: String,
    pub valid_days: u32,
    /// Date de délivrance (début de validité) ; None = maintenant.
    pub not_before: Option<DateTime<Utc>>,
}

impl Default for CertBuilder {
    fn default() -> Self {
        Self {
            alias: String::new(),
            algorithm: KeyAlgorithm::Ed25519,
            common_name: String::new(),
            org: String::new(),
            country: "US".into(),
            email: String::new(),
            valid_days: 365,
            not_before: None,
        }
    }
}

impl CertBuilder {
    pub fn build(self) -> Result<CertEntry> {
        // ring (utilisé par rcgen) ne sait pas générer des clés RSA.
        // Pour RSA on génère via le crate `rsa` puis on charge le PKCS#8 DER dans rcgen.
        let key_pair = match &self.algorithm {
            a if a.is_rsa() => generate_rsa_keypair(a.rsa_bits().unwrap_or(3072))?,
            KeyAlgorithm::Ed25519 => {
                KeyPair::generate_for(&PKCS_ED25519)
                    .map_err(|e| AppError::Certificate(format!("Key generation: {}", e)))?
            }
            KeyAlgorithm::EcdsaP256 => {
                KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
                    .map_err(|e| AppError::Certificate(format!("Key generation: {}", e)))?
            }
            KeyAlgorithm::EcdsaP384 => {
                KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
                    .map_err(|e| AppError::Certificate(format!("Key generation: {}", e)))?
            }
            // Couvert par la branche RSA ci-dessus.
            _ => unreachable!("type RSA traité plus haut"),
        };

        let mut params = CertificateParams::default();
        // Add Code Signing EKU so certs can be used for Windows Authenticode
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, self.common_name.clone());
        if !self.org.is_empty() {
            dn.push(DnType::OrganizationName, self.org.clone());
        }
        if !self.country.is_empty() {
            dn.push(DnType::CountryName, self.country.clone());
        }
        params.distinguished_name = dn;
        if !self.email.is_empty() {
            let ia5_email = Ia5String::try_from(self.email.clone())
                .map_err(|e| AppError::Certificate(format!("Invalid email: {}", e)))?;
            params.subject_alt_names = vec![SanType::Rfc822Name(ia5_email)];
        }

        let now = Utc::now();
        // Date de délivrance choisie (passée ou future), sinon maintenant.
        let start = self.not_before.unwrap_or(now);
        let exp = start + Duration::days(self.valid_days as i64);

        params.not_before = chrono_to_offset(start);
        params.not_after = chrono_to_offset(exp);

        let cert = params.self_signed(&key_pair)
            .map_err(|e| AppError::Certificate(e.to_string()))?;

        let cert_pem = cert.pem();
        let key_der = key_pair.serialize_der();
        let fingerprint = cert_fingerprint(&cert_pem)?;

        Ok(CertEntry {
            alias: self.alias,
            algorithm: self.algorithm,
            certificate_pem: cert_pem,
            private_key_pkcs8_der_b64: B64.encode(&key_der),
            fingerprint,
            created_at: now,
            expires_at: Some(exp),
            subject_cn: self.common_name,
            subject_email: self.email,
            history: vec![],
            origin: crate::vault::types::CertOrigin::Created,
            key_profile: None,
        })
    }
}

fn chrono_to_offset(dt: DateTime<Utc>) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(dt.timestamp())
        .unwrap_or(OffsetDateTime::now_utc())
}

/// Génère une paire de clés RSA via le crate `rsa` (ring ne supporte pas
/// la génération RSA) et la charge dans rcgen via PKCS#8 DER.
fn generate_rsa_keypair(bits: usize) -> Result<KeyPair> {
    use rsa::RsaPrivateKey;

    let mut rng = rand::thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, bits)
        .map_err(|e| AppError::Certificate(format!("RSA {}-bit generation: {}", bits, e)))?;

    // Exporté en PKCS#8 PEM puis rechargé dans rcgen
    // (ring - backend de rcgen - ne génère pas de clés RSA)
    let pem_str = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| AppError::Certificate(format!("RSA PKCS#8 PEM: {}", e)))?;

    KeyPair::from_pkcs8_pem_and_sign_algo(&pem_str, &PKCS_RSA_SHA256)
        .map_err(|e| AppError::Certificate(format!("rcgen key import: {}", e)))
}

pub fn import_pem(alias: String, pem_text: &str, private_key_pem: Option<&str>) -> Result<CertEntry> {
    let cert_pem = extract_cert_pem(pem_text)?;
    let fingerprint = cert_fingerprint(&cert_pem)?;
    let (subject_cn, expires_at, algorithm) = parse_cert_info(&cert_pem)?;

    let private_key_pkcs8_der_b64 = if let Some(key_pem) = private_key_pem {
        let pem_obj = pem::parse(key_pem)
            .map_err(|e| AppError::Certificate(format!("Invalid private key PEM: {}", e)))?;
        B64.encode(pem_obj.contents())
    } else {
        // Try extracting from the same PEM text if it contains a PRIVATE KEY block
        extract_key_from_pem(pem_text).unwrap_or_default()
    };

    Ok(CertEntry {
        alias,
        algorithm,
        certificate_pem: cert_pem,
        private_key_pkcs8_der_b64,
        fingerprint,
        created_at: Utc::now(),
        expires_at,
        subject_cn,
        subject_email: String::new(),
        history: vec![],
        origin: crate::vault::types::CertOrigin::Pem,
        key_profile: None,
    })
}

pub fn import_der(alias: String, der_bytes: &[u8], private_key_der: Option<&[u8]>) -> Result<CertEntry> {
    let pem_text = pem_encode(&Pem::new("CERTIFICATE", der_bytes.to_vec()));
    let key_pem = private_key_der.map(|d| {
        pem_encode(&Pem::new("PRIVATE KEY", d.to_vec()))
    });
    let mut entry = import_pem(alias, &pem_text, key_pem.as_deref())?;
    entry.origin = crate::vault::types::CertOrigin::Der;
    Ok(entry)
}

/// Import d'un fichier de certificat quel que soit son encodage : beaucoup de `.cer` sont en
/// texte (Base64, « PEM ») et d'autres en binaire (DER), sans que l'extension le dise.
pub fn import_file(alias: String, bytes: &[u8]) -> Result<CertEntry> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("-----BEGIN") {
        import_pem(alias, &text, None)
    } else {
        import_der(alias, bytes, None)
    }
}

fn extract_cert_pem(pem_text: &str) -> Result<String> {
    let pems = pem_parse_many(pem_text)
        .map_err(|e| AppError::Certificate(e.to_string()))?;
    for pem_obj in pems {
        if pem_obj.tag() == "CERTIFICATE" {
            return Ok(pem_encode(&pem_obj));
        }
    }
    Err(AppError::Certificate("errors.no_pem_block".into()))
}

fn extract_key_from_pem(pem_text: &str) -> Option<String> {
    let pems = pem_parse_many(pem_text).ok()?;
    for pem_obj in pems {
        let tag = pem_obj.tag();
        if tag == "PRIVATE KEY" || tag == "RSA PRIVATE KEY" || tag == "EC PRIVATE KEY" {
            return Some(B64.encode(pem_obj.contents()));
        }
    }
    None
}

pub fn cert_fingerprint(cert_pem: &str) -> Result<String> {
    let pem_obj = pem_parse(cert_pem)
        .map_err(|e| AppError::Certificate(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(pem_obj.contents());
    let hash = hasher.finalize();
    let hex_parts: Vec<String> = hash.iter().map(|b| format!("{:02X}", b)).collect();
    Ok(format!("SHA256:{}", hex_parts.join(":")))
}

fn parse_cert_info(cert_pem: &str) -> Result<(String, Option<DateTime<Utc>>, KeyAlgorithm)> {
    use x509_parser::prelude::*;

    let pem_obj = pem_parse(cert_pem)
        .map_err(|e| AppError::Certificate(e.to_string()))?;
    let (_, cert) = X509Certificate::from_der(pem_obj.contents())
        .map_err(|e| AppError::Certificate(format!("X.509 parse: {:?}", e)))?;

    let cn = cert.subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("Unknown")
        .to_string();

    let expires = {
        let ts = cert.validity().not_after.timestamp();
        DateTime::from_timestamp(ts, 0)
    };

    let algorithm = detect_algorithm(&cert);
    Ok((cn, expires, algorithm))
}

fn detect_algorithm(cert: &x509_parser::certificate::X509Certificate) -> KeyAlgorithm {
    use x509_parser::public_key::PublicKey;
    let spki = cert.public_key();
    let oid = spki.algorithm.algorithm.to_string();
    match oid.as_str() {
        "1.3.101.112" => KeyAlgorithm::Ed25519,
        // Courbe donnée par les paramètres : P-384 (1.3.132.0.34), sinon P-256.
        "1.2.840.10045.2.1" => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
            if curve == "1.3.132.0.34" { KeyAlgorithm::EcdsaP384 } else { KeyAlgorithm::EcdsaP256 }
        }
        // Taille réelle de la clé RSA importée.
        "1.2.840.113549.1.1.1" => match spki.parsed() {
            Ok(PublicKey::RSA(k)) => match k.key_size() {
                n if n >= 8192 => KeyAlgorithm::Rsa8192,
                n if n >= 4096 => KeyAlgorithm::Rsa4096,
                n if n >= 3072 => KeyAlgorithm::Rsa3072,
                _ => KeyAlgorithm::Rsa2048,
            },
            _ => KeyAlgorithm::Rsa2048,
        },
        _ => KeyAlgorithm::Ed25519,
    }
}

pub fn export_public_der(entry: &CertEntry) -> Result<Vec<u8>> {
    let pem_obj = pem_parse(&entry.certificate_pem)
        .map_err(|e| AppError::Certificate(e.to_string()))?;
    Ok(pem_obj.into_contents())
}

#[cfg(test)]
mod import_tests {
    use super::*;

    #[test]
    fn certificate_files_are_read_whatever_their_encoding() {
        let entry = CertBuilder { alias: "a".into(), algorithm: KeyAlgorithm::EcdsaP256, common_name: "Essai".into(), ..Default::default() }.build().unwrap();
        let der = export_public_der(&entry).unwrap();
        // .cer binaire (DER) et .cer texte (PEM, fins de ligne Windows).
        let from_der = import_file("d".into(), &der).unwrap();
        let pem_crlf = entry.certificate_pem.replace('\n', "\r\n");
        let from_pem = import_file("p".into(), pem_crlf.as_bytes()).unwrap();
        assert_eq!(from_der.fingerprint, entry.fingerprint);
        assert_eq!(from_pem.fingerprint, entry.fingerprint);
        assert_eq!(from_der.algorithm, KeyAlgorithm::EcdsaP256);
        assert_eq!(from_der.origin, crate::vault::types::CertOrigin::Der);
        assert_eq!(from_pem.origin, crate::vault::types::CertOrigin::Pem);
        assert_eq!(entry.origin, crate::vault::types::CertOrigin::Created);
        assert!(import_file("x".into(), b"pas un certificat").is_err());
    }

    #[test]
    fn imported_key_sizes_and_curves_are_detected() {
        for algorithm in [KeyAlgorithm::Rsa3072, KeyAlgorithm::EcdsaP384] {
            let entry = CertBuilder { alias: "a".into(), algorithm: algorithm.clone(), common_name: "Essai".into(), ..Default::default() }.build().unwrap();
            let back = import_file("b".into(), entry.certificate_pem.as_bytes()).unwrap();
            assert_eq!(back.algorithm, algorithm);
        }
    }

    #[test]
    fn issue_date_sets_the_validity_window() {
        let start = chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap().and_utc();
        let entry = CertBuilder { alias: "a".into(), algorithm: KeyAlgorithm::EcdsaP256, common_name: "Essai".into(), valid_days: 31, not_before: Some(start), ..Default::default() }.build().unwrap();
        assert_eq!(entry.expires_at.unwrap().date_naive(), chrono::NaiveDate::from_ymd_opt(2026, 2, 1).unwrap());
    }
}
