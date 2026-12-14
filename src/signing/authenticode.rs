use std::path::Path;
// Authenticode signing itself only exists on Windows.
#[cfg(target_os = "windows")]
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

/// Serveur d'horodatage des scripts signés avec un certificat du coffre.
#[cfg(target_os = "windows")]
const TIMESTAMP_URL: &str = "http://timestamp.digicert.com";
#[cfg(target_os = "windows")]
use pem::parse as pem_parse;

use crate::error::{AppError, Result};
use crate::vault::types::CertEntry;
#[cfg(target_os = "windows")]
use crate::vault::types::KeyAlgorithm;

/// Returns true if this file should be signed with Authenticode (embedded), not sidecar.
pub fn is_authenticode_target(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
            .as_deref(),
        Some("ps1" | "psm1" | "psd1")
    )
}

#[cfg(target_os = "windows")]
/// Validates that the cert+algorithm combination is compatible with Windows Authenticode.
pub fn check_authenticode_compat(cert: &CertEntry) -> Result<()> {
    if cert.algorithm == KeyAlgorithm::Ed25519 {
        return Err(AppError::Signing(
            "Ed25519 is not supported by Windows Authenticode. \
             Use RSA 2048/4096 or ECDSA P-256/P-384 for script signing."
                .into(),
        ));
    }
    if cert.private_key_pkcs8_der_b64.is_empty() {
        return Err(AppError::Signing("errors.no_private_key".into()));
    }
    if !has_code_signing_eku(cert)? {
        return Err(AppError::Signing(
            "This certificate does not have the Code Signing EKU (1.3.6.1.5.5.7.3.3). \
             Recreate the certificate - new certificates include this EKU automatically."
                .into(),
        ));
    }
    Ok(())
}

/// Signs a PowerShell script file with Windows Authenticode (embedded, in-place), by the
/// Windows signing API (`crate::native::crypt`): the key is loaded in memory only, never
/// written to disk nor added to the Windows store, and no PowerShell is launched.
#[cfg(target_os = "windows")]
pub fn sign_script(file_path: &Path, cert: &CertEntry) -> Result<()> {
    use crate::native::crypt;
    check_authenticode_compat(cert)?;
    let pfx_bytes = build_pfx(cert)?;
    let pfx = crypt::open_pfx(&pfx_bytes, PFX_PASSWORD).map_err(|e| AppError::Signing(format!("PFX: {e:?}")))?;
    let thumbprint = pfx.cert.thumbprint();
    // Horodatage d'abord ; serveur injoignable : signature sans horodatage.
    let outcome = pfx.cert.sign_file(file_path, TIMESTAMP_URL).or_else(|_| pfx.cert.sign_file(file_path, ""));
    // Signature relue par Windows : seule preuve qu'elle a bien été écrite.
    let written = rusty_core::signature::read_file(file_path);
    if written.thumbprint.eq_ignore_ascii_case(&thumbprint) {
        return Ok(());
    }
    match outcome {
        Err(hr) => Err(AppError::Signing(format!("Authenticode signing failed: {}", crypt::hresult_text(hr)))),
        Ok(()) => Err(AppError::Signing(format!("Authenticode signing failed: {}", written.status))),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn sign_script(_file_path: &Path, _cert: &CertEntry) -> Result<()> {
    Err(AppError::Signing(
        "Authenticode signing is only supported on Windows".into(),
    ))
}

/// Mot de passe du PFX éphémère (jamais écrit : il ne protège qu'un tampon en mémoire).
#[cfg(target_os = "windows")]
const PFX_PASSWORD: &str = "rseal";

#[cfg(target_os = "windows")]
fn build_pfx(cert: &CertEntry) -> Result<Vec<u8>> {
    build_pfx_with(cert, PFX_PASSWORD)
}

/// PFX (certificat et clé du coffre) protégé par `password`.
#[cfg(target_os = "windows")]
pub(crate) fn build_pfx_with(cert: &CertEntry, password: &str) -> Result<Vec<u8>> {
    let key_der = B64.decode(&cert.private_key_pkcs8_der_b64)
        .map_err(|e| AppError::Signing(format!("Key decode: {}", e)))?;

    let cert_der = pem_parse(&cert.certificate_pem)
        .map_err(|e| AppError::Signing(format!("Cert PEM: {}", e)))?
        .into_contents();

    let pfx = p12::PFX::new(&cert_der, &key_der, None, password, &cert.alias)
        .ok_or_else(|| AppError::Signing("errors.pfx_build".into()))?;

    Ok(pfx.to_der())
}

/// Verifies an Authenticode-signed file through Windows (WinTrust, via the kit).
/// Returns (is_valid, status_str, signer_subject, timestamp_subject). A signature from a
/// certificate Windows does not trust (self-signed vault certificate) is still a valid
/// signature of the file: `NotTrusted` counts as valid, `HashMismatch` never does.
#[cfg(target_os = "windows")]
pub fn verify_script(file_path: &Path) -> Result<(bool, String, String, String)> {
    let s = rusty_core::signature::read_file(file_path);
    let subject = |der: &Option<Vec<u8>>| der.as_deref().and_then(crate::native::crypt::Cert::from_der).map(|c| c.subject()).unwrap_or_default();
    let is_valid = matches!(s.status.as_str(), "Valid" | "NotTrusted");
    Ok((is_valid, s.status.clone(), subject(&s.signer_der), subject(&s.timestamp_der)))
}

#[cfg(not(target_os = "windows"))]
pub fn verify_script(_file_path: &Path) -> Result<(bool, String, String, String)> {
    Err(AppError::Signing(
        "Authenticode verification is only supported on Windows".into(),
    ))
}

#[cfg(target_os = "windows")]
fn has_code_signing_eku(cert: &CertEntry) -> Result<bool> {
    use x509_parser::prelude::*;
    use x509_parser::extensions::ParsedExtension;

    if cert.certificate_pem.is_empty() {
        return Ok(false);
    }

    let pem_obj = pem_parse(&cert.certificate_pem)
        .map_err(|e| AppError::Signing(format!("Cert PEM: {}", e)))?;
    let (_, x509) = X509Certificate::from_der(pem_obj.contents())
        .map_err(|e| AppError::Signing(format!("X.509 parse: {:?}", e)))?;

    let mut found_eku = false;
    for ext in x509.extensions() {
        if let ParsedExtension::ExtendedKeyUsage(eku) = ext.parsed_extension() {
            found_eku = true;
            if eku.code_signing || eku.any {
                return Ok(true);
            }
        }
    }

    // No EKU extension = unrestricted (treat as compatible)
    Ok(!found_eku)
}
