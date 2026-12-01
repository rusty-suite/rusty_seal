//! Lecteur de certificats : pour un ou plusieurs fichiers, les certificats qu'ils portent.
//!
//! - fichier de certificat (.cer, .crt, .pem, .der) : chaque certificat qu'il contient ;
//! - programme ou script signé (Authenticode : .exe, .dll, .msi, .ps1…) : état de la
//!   signature selon Windows, certificat du signataire et de l'horodatage ;
//! - signature Rusty Seal (`.sig`, ou fichier accompagné de son `.sig`) : certificat du
//!   signataire et vérification de la signature.
//!
//! Lecture seule : aucun fichier n'est modifié.

use std::path::{Path, PathBuf};

/// Informations lisibles d'un certificat.
#[derive(Debug, Clone, PartialEq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    /// Jours restants (négatif = expiré).
    pub days_left: i64,
    pub algorithm: String,
    pub fingerprint: String,
    pub self_signed: bool,
    pub code_signing: bool,
}

/// Ce que porte un fichier.
#[derive(Debug, Clone, PartialEq)]
// Authenticode n'existe que sous Windows : variante jamais construite ailleurs (un tel
// avertissement fait planter rustc 1.94 sous Linux).
#[cfg_attr(not(windows), allow(dead_code))]
pub enum FileCerts {
    /// Fichier de certificat(s).
    CertFile(Vec<CertInfo>),
    /// Signature Authenticode selon Windows (`status` : Valid, NotSigned, HashMismatch…).
    Authenticode { status: String, message: String, signer: Option<CertInfo>, timestamp: Option<CertInfo> },
    /// Signature Rusty Seal (`.sig`) : signataire, date, résultat de la vérification.
    Sidecar { signer: Option<CertInfo>, signed_at: String, verified: Result<(), String> },
    /// Aucun certificat trouvé.
    Nothing,
    /// Fichier illisible.
    Error(String),
}

/// Lit un certificat DER.
pub fn info_from_der(der: &[u8]) -> Option<CertInfo> {
    use x509_parser::prelude::*;
    use x509_parser::public_key::PublicKey;
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let date = |t: ASN1Time| chrono::DateTime::from_timestamp(t.timestamp(), 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default();
    let not_after_ts = cert.validity().not_after.timestamp();
    let algorithm = match cert.public_key().parsed() {
        Ok(PublicKey::RSA(k)) => format!("RSA {}", k.key_size()),
        Ok(PublicKey::EC(_)) => {
            let curve = cert.public_key().algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
            match curve.as_str() {
                "1.2.840.10045.3.1.7" => "ECDSA P-256".into(),
                "1.3.132.0.34" => "ECDSA P-384".into(),
                "1.3.132.0.35" => "ECDSA P-521".into(),
                _ => "ECDSA".into(),
            }
        }
        _ if cert.public_key().algorithm.algorithm.to_id_string() == "1.3.101.112" => "Ed25519".into(),
        _ => cert.public_key().algorithm.algorithm.to_id_string(),
    };
    let code_signing = cert.extended_key_usage().ok().flatten().is_some_and(|e| e.value.code_signing);
    use sha2::{Digest, Sha256};
    Some(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: date(cert.validity().not_before),
        not_after: date(cert.validity().not_after),
        days_left: (not_after_ts - chrono::Utc::now().timestamp()) / 86_400,
        algorithm,
        fingerprint: Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"),
        self_signed: cert.subject() == cert.issuer(),
        code_signing,
    })
}

/// Certificats d'un fichier de certificat (PEM : tous les blocs ; sinon un DER).
pub fn read_cert_file(bytes: &[u8]) -> Vec<CertInfo> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("-----BEGIN") {
        pem::parse_many(text.as_bytes()).unwrap_or_default().iter().filter(|p| p.tag() == "CERTIFICATE").filter_map(|p| info_from_der(p.contents())).collect()
    } else {
        info_from_der(bytes).into_iter().collect()
    }
}

fn is_cert_file(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    matches!(ext.as_str(), "cer" | "crt" | "pem" | "der")
}

/// Signature Rusty Seal : fichier `.sig` lui-même, ou `.sig` à côté du fichier.
fn sidecar(path: &Path) -> Option<FileCerts> {
    let (sig, original) = if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("sig")) {
        (path.to_path_buf(), path.with_extension(""))
    } else {
        let s = crate::signing::sig_path_for(path);
        if !s.exists() {
            return None;
        }
        (s, path.to_path_buf())
    };
    let text = match std::fs::read_to_string(&sig) {
        Ok(t) => t,
        Err(e) => return Some(FileCerts::Error(e.to_string())),
    };
    let file = match crate::signing::format::SignatureFile::from_json(&text) {
        Ok(f) => f,
        Err(e) => return Some(FileCerts::Error(e.to_string())),
    };
    let signer = pem::parse(file.certificate_pem.as_bytes()).ok().and_then(|p| info_from_der(p.contents()));
    let verified = if original.exists() {
        match crate::signing::verify_signature(&original, &sig) {
            Ok(r) if r.is_valid() => Ok(()),
            Ok(r) => Err(r.message()),
            Err(e) => Err(e.to_string()),
        }
    } else {
        Err(format!("fichier signé introuvable : {}", original.display()))
    };
    Some(FileCerts::Sidecar { signer, signed_at: file.signed_at.format("%Y-%m-%d %H:%M").to_string(), verified })
}

/// Lit tous les fichiers (un seul appel à Windows pour les signatures Authenticode).
pub fn inspect(files: &[PathBuf]) -> Vec<(PathBuf, FileCerts)> {
    // Programmes ET scripts (la liste de la signature par clé ; celle du coffre ne couvre
    // que les scripts).
    let authenticode: Vec<PathBuf> = files.iter().filter(|p| crate::keys::is_authenticode_target(p)).cloned().collect();
    let mut signed = authenticode_signatures(&authenticode);
    files
        .iter()
        .map(|p| {
            let result = if is_cert_file(p) {
                match std::fs::read(p) {
                    Ok(b) => match read_cert_file(&b) {
                        v if v.is_empty() => FileCerts::Nothing,
                        v => FileCerts::CertFile(v),
                    },
                    Err(e) => FileCerts::Error(e.to_string()),
                }
            } else if let Some(i) = signed.iter().position(|(q, _)| q == p) {
                let r = signed.remove(i).1;
                // Programme sans signature Authenticode mais avec un .sig : on montre le .sig.
                match (&r, sidecar(p)) {
                    (FileCerts::Authenticode { signer: None, .. }, Some(s)) => s,
                    _ => r,
                }
            } else {
                sidecar(p).unwrap_or(FileCerts::Nothing)
            };
            (p.clone(), result)
        })
        .collect()
}

/// Signatures Authenticode selon Windows (`Get-AuthenticodeSignature`), certificats en DER.
#[cfg(windows)]
fn authenticode_signatures(files: &[PathBuf]) -> Vec<(PathBuf, FileCerts)> {
    use base64::Engine as _;
    if files.is_empty() {
        return Vec::new();
    }
    let script = r#"
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
# Sans @() : sous PowerShell 5.1, @(... | ConvertFrom-Json) donne UN élément contenant toute
# la liste, et chaque fichier n'était jamais lu séparément.
$files = [Console]::In.ReadToEnd() | ConvertFrom-Json
$out = @(foreach ($f in $files) {
  $s = Get-AuthenticodeSignature -LiteralPath $f
  # Signataire écrit dans le fichier d'abord ; sinon celui que donne Windows (catalogue).
  $e = $null
  try { $e = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 ([System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($f)) } catch {}
  $signer = if ($e) { $e.RawData } elseif ($s.SignerCertificate) { $s.SignerCertificate.RawData } else { $null }
  @{ path = $f; status = [string]$s.Status; message = [string]$s.StatusMessage
     signer = $(if ($signer) { [Convert]::ToBase64String($signer) } else { '' })
     ts = $(if ($s.TimeStamperCertificate) { [Convert]::ToBase64String($s.TimeStamperCertificate.RawData) } else { '' }) }
})
ConvertTo-Json -InputObject $out -Compress -Depth 3
"#;
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let run = || -> Option<Vec<serde_json::Value>> {
        use std::io::Write;
        let mut child = crate::proc::command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            // Messages de progression de PowerShell (CLIXML) : hors du terminal en mode `verify`.
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let list: Vec<String> = files.iter().map(|p| p.display().to_string()).collect();
        child.stdin.take()?.write_all(serde_json::to_string(&list).ok()?.as_bytes()).ok()?;
        let out = child.wait_with_output().ok()?;
        serde_json::from_slice(&out.stdout).ok()
    };
    let b64 = |v: &serde_json::Value| v.as_str().filter(|s| !s.is_empty()).and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok());
    run()
        .unwrap_or_default()
        .iter()
        .filter_map(|v| {
            let path = PathBuf::from(v["path"].as_str()?);
            Some((
                path,
                FileCerts::Authenticode {
                    status: v["status"].as_str().unwrap_or("").to_string(),
                    message: v["message"].as_str().unwrap_or("").to_string(),
                    signer: b64(&v["signer"]).and_then(|d| info_from_der(&d)),
                    timestamp: b64(&v["ts"]).and_then(|d| info_from_der(&d)),
                },
            ))
        })
        .collect()
}

#[cfg(not(windows))]
fn authenticode_signatures(_files: &[PathBuf]) -> Vec<(PathBuf, FileCerts)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::types::KeyAlgorithm;

    #[test]
    fn certificate_files_and_sidecars_are_read() {
        let d = tempfile::tempdir().unwrap();
        let entry = crate::cert::CertBuilder { alias: "a".into(), algorithm: KeyAlgorithm::Rsa2048, common_name: "Lecteur".into(), valid_days: 30, ..Default::default() }.build().unwrap();
        // Fichier PEM avec deux certificats, fichier DER.
        let pem2 = format!("{}{}", entry.certificate_pem, entry.certificate_pem);
        std::fs::write(d.path().join("deux.pem"), &pem2).unwrap();
        std::fs::write(d.path().join("un.der"), crate::cert::export_public_der(&entry).unwrap()).unwrap();
        // Fichier signé avec son .sig.
        let doc = d.path().join("doc.txt");
        std::fs::write(&doc, b"contenu").unwrap();
        let sig = crate::signing::sign_file(&doc, &entry, Default::default()).unwrap();
        std::fs::write(crate::signing::sig_path_for(&doc), sig.to_json_pretty()).unwrap();
        std::fs::write(d.path().join("vide.txt"), b"x").unwrap();
        let files = vec![d.path().join("deux.pem"), d.path().join("un.der"), doc.clone(), d.path().join("vide.txt")];
        let out = inspect(&files);
        match &out[0].1 {
            FileCerts::CertFile(v) => {
                assert_eq!(v.len(), 2);
                assert!(v[0].subject.contains("Lecteur"));
                assert_eq!(v[0].algorithm, "RSA 2048");
                assert!(v[0].self_signed && v[0].code_signing);
                assert!((28..=30).contains(&v[0].days_left));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(&out[1].1, FileCerts::CertFile(v) if v.len() == 1));
        match &out[2].1 {
            FileCerts::Sidecar { signer, verified, .. } => {
                assert!(signer.as_ref().unwrap().subject.contains("Lecteur"));
                assert!(verified.is_ok(), "{verified:?}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(out[3].1, FileCerts::Nothing);
        // Fichier modifié après signature : la vérification échoue.
        std::fs::write(&doc, b"autre contenu").unwrap();
        assert!(matches!(&inspect(&[doc])[0].1, FileCerts::Sidecar { verified: Err(_), .. }));
    }
}
