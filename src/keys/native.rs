//! Accès aux clés externes par l'API de Windows : liste du magasin, vérification,
//! signature. Remplace les scripts PowerShell d'autrefois, dont le lancement faisait
//! réagir les antivirus (voir `crate::native::crypt`).
//!
//! Pour un lot de fichiers, la clé n'est ouverte qu'une fois : le PIN d'une carte n'est
//! demandé qu'une fois. Une clé du magasin (carte, jeton) signe les programmes par
//! `signtool` (outil de signature de Microsoft, lancé directement) quand il est installé :
//! c'est le chemin éprouvé avec les cartes à puce, un seul appel pour tout le lot.

use super::{Availability, KeyProfile, KeySource, Reason, StoreCert};
use crate::native::crypt::{self, Cert, DigestSign, Pfx, PfxError};
use sha2::Digest;
use std::path::{Path, PathBuf};

/// Certificat de signature ouvert : du magasin, ou d'un PFX chargé en mémoire.
enum Signer {
    Store(Cert),
    Pfx(Pfx),
}

impl Signer {
    fn cert(&self) -> &Cert {
        match self {
            Signer::Store(c) => c,
            Signer::Pfx(p) => &p.cert,
        }
    }
}

/// Codes d'erreur d'une carte à puce liés au PIN, traduits par l'interface.
fn pin_code(hr_text: &str) -> Option<&'static str> {
    if hr_text.contains("0x8010006E") || hr_text.contains("0x800704C7") {
        Some("PIN_CANCELLED")
    } else if hr_text.contains("0x8010006C") {
        Some("PIN_BLOCKED")
    } else if hr_text.contains("0x8010006B") {
        Some("PIN_WRONG")
    } else {
        None
    }
}

/// Ouvre le certificat du profil (sans encore toucher à la clé).
fn open(profile: &KeyProfile, password: &str) -> Result<Signer, (Reason, String)> {
    match &profile.source {
        KeySource::WindowsStore { thumbprint } => crypt::find_by_thumbprint(thumbprint).map(Signer::Store).ok_or_else(|| {
            // Détail pour le journal : combien de certificats avec clé privée Windows montre.
            let visible = crypt::personal_certs().iter().filter(|c| c.has_private_key()).count();
            (Reason::NotFound, format!("{thumbprint} ; {visible} certificat(s) avec clé privée visibles"))
        }),
        KeySource::PfxFile { path } => {
            let bytes = std::fs::read(path).map_err(|_| (Reason::NoFile, path.display().to_string()))?;
            crypt::open_pfx(&bytes, password).map(Signer::Pfx).map_err(|e| match e {
                PfxError::BadPassword => (Reason::BadPassword, String::new()),
                PfxError::NoKey => (Reason::NoKey, String::new()),
                PfxError::Other(d) => (Reason::BadPassword, d),
            })
        }
    }
}

/// Usage « signature de code » (EKU 1.3.6.1.5.5.7.3.3) présent dans le certificat.
fn has_code_signing(der: &[u8]) -> bool {
    use x509_parser::extensions::ParsedExtension;
    use x509_parser::prelude::*;
    let Ok((_, x)) = X509Certificate::from_der(der) else { return false };
    x.extensions().iter().any(|e| matches!(e.parsed_extension(), ParsedExtension::ExtendedKeyUsage(k) if k.code_signing))
}

/// Date ISO 8601 au format de .NET (« o »), celui des profils déjà enregistrés.
fn iso(d: chrono::DateTime<chrono::Utc>) -> String {
    d.format("%Y-%m-%dT%H:%M:%S.0000000Z").to_string()
}

pub fn list_store() -> Result<Vec<StoreCert>, String> {
    let mut certs: Vec<StoreCert> = crypt::personal_certs()
        .into_iter()
        .filter(|c| c.has_private_key())
        .map(|c| {
            let der = c.der();
            StoreCert {
                thumbprint: c.thumbprint(),
                subject: c.subject(),
                issuer: c.issuer(),
                not_after: iso(c.not_after()),
                code_signing: has_code_signing(&der),
                algorithm: super::algorithm_of(&der).unwrap_or_default(),
            }
        })
        .collect();
    // Même certificat dans les deux magasins (utilisateur et ordinateur) : une seule ligne.
    let mut seen = std::collections::HashSet::new();
    certs.retain(|c| seen.insert(c.thumbprint.clone()));
    certs.sort_by(|a, b| b.code_signing.cmp(&a.code_signing).then(a.subject.cmp(&b.subject)));
    Ok(certs)
}

pub fn check(profile: &KeyProfile, password: &str) -> Availability {
    let unavailable = |reason: Reason, detail: String| {
        log::warn!("Clé « {} » indisponible : {reason:?} {detail}", profile.name);
        Availability::Unavailable { reason, detail }
    };
    let signer = match open(profile, password) {
        Ok(s) => s,
        Err((reason, detail)) => return unavailable(reason, detail),
    };
    let cert = signer.cert();
    let not_after = cert.not_after();
    if not_after < chrono::Utc::now() {
        return unavailable(Reason::Expired, iso(not_after));
    }
    // Clé accessible ? (Un PFX : sans fenêtre ; une carte : Windows peut la réclamer.)
    if !cert.has_private_key() && matches!(signer, Signer::Store(_)) {
        return unavailable(Reason::NoKey, String::new());
    }
    if let Err(hr) = cert.private_key(matches!(signer, Signer::Pfx(_))) {
        return unavailable(Reason::NoKey, crypt::hresult_text(hr));
    }
    Availability::Ready { cert_der: cert.der(), subject: cert.subject(), not_after: iso(not_after) }
}

/// Élément d'un lot à signer.
pub enum Item {
    /// Signature Authenticode intégrée au fichier.
    Authenticode(PathBuf),
    /// Octets à signer (message canonique d'un `.sig`).
    Data(Vec<u8>),
}

/// Résultat d'un élément.
#[derive(Debug, Default)]
pub struct ItemResult {
    pub ok: bool,
    /// Signature brute en base64 (éléments `Data`).
    pub sig: String,
    pub timestamped: bool,
    pub detail: String,
}

/// Le fichier porte une signature intégrée du certificat `thumbprint` (lue par Windows ;
/// un certificat de test non approuvé compte aussi : la signature est bien écrite).
fn signed_by(path: &Path, thumbprint: &str) -> Option<rusty_core::signature::FileSignature> {
    let s = rusty_core::signature::read_file(path);
    s.thumbprint.eq_ignore_ascii_case(thumbprint).then_some(s)
}

fn done(sig: rusty_core::signature::FileSignature) -> ItemResult {
    ItemResult { ok: true, timestamped: sig.timestamp_der.is_some(), ..Default::default() }
}

/// Signe tous les programmes restants en un seul appel à signtool (un seul PIN).
fn run_signtool(tool: &Path, thumbprint: &str, timestamp: &str, files: &[&Path]) -> String {
    let mut cmd = crate::proc::command(tool);
    cmd.args(["sign", "/fd", "SHA256", "/sha1", thumbprint]);
    if !timestamp.is_empty() {
        cmd.args(["/tr", timestamp, "/td", "SHA256"]);
    }
    cmd.args(files);
    match cmd.output() {
        Ok(o) => format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string(),
        Err(e) => e.to_string(),
    }
}

/// Signe le lot ; erreur globale (clé absente…) ou un résultat par élément, dans l'ordre.
pub fn sign(profile: &KeyProfile, password: &str, items: &[Item]) -> Result<Vec<ItemResult>, (Reason, String)> {
    let signer = open(profile, password)?;
    let cert = signer.cert();
    let thumbprint = cert.thumbprint();
    let timestamp = profile.timestamp_url.trim();
    // Clé du magasin (carte, jeton, SimplySign) : signtool d'abord s'il est installé. Un PFX
    // est toujours signé ici (son mot de passe ne passe jamais en argument d'un programme).
    let signtool = matches!(signer, Signer::Store(_)).then(super::find_signtool).flatten();
    let silent = matches!(signer, Signer::Pfx(_));
    let mut results: Vec<Option<ItemResult>> = items.iter().map(|_| None).collect();
    let mut notes: Vec<String> = items.iter().map(|_| String::new()).collect();
    let mut pending: Vec<usize> = Vec::new();
    let mut key = None;
    // Après un PIN annulé, faux ou bloqué, les fichiers suivants ne redemandent rien.
    let mut pin_stop: Option<String> = None;

    for (i, item) in items.iter().enumerate() {
        match item {
            Item::Authenticode(path) => {
                if signtool.is_some() {
                    pending.push(i);
                    continue;
                }
                if let Some(stop) = &pin_stop {
                    results[i] = Some(ItemResult { detail: stop.clone(), ..Default::default() });
                    continue;
                }
                // Avec horodatage d'abord ; serveur injoignable : signature sans horodatage
                // (valable jusqu'à l'expiration du certificat, signalé par l'interface).
                let mut outcome = cert.sign_file(path, timestamp);
                if outcome.is_err() && !timestamp.is_empty() && signed_by(path, &thumbprint).is_none() {
                    if let Err(hr) = outcome {
                        notes[i] = crypt::hresult_text(hr);
                    }
                    outcome = cert.sign_file(path, "");
                }
                match (signed_by(path, &thumbprint), outcome) {
                    (Some(s), _) => results[i] = Some(done(s)),
                    (None, Err(hr)) => {
                        let text = crypt::hresult_text(hr);
                        if let Some(code) = pin_code(&text) {
                            pin_stop = Some(format!("{code} {text}"));
                        }
                        notes[i] = format!("{} {text}", notes[i]).trim().to_string();
                        pending.push(i);
                    }
                    (None, Ok(())) => pending.push(i),
                }
            }
            Item::Data(bytes) => {
                let algorithm = super::algorithm_of(&cert.der()).unwrap_or_default();
                let (kind, digest) = if algorithm.starts_with("ECDSA P-384") {
                    (DigestSign::Ecdsa, sha2::Sha384::digest(bytes).to_vec())
                } else if algorithm.starts_with("ECDSA") {
                    (DigestSign::Ecdsa, sha2::Sha256::digest(bytes).to_vec())
                } else {
                    (DigestSign::RsaSha256, sha2::Sha256::digest(bytes).to_vec())
                };
                if key.is_none() {
                    key = Some(cert.private_key(silent).map_err(|hr| (Reason::NoKey, crypt::hresult_text(hr)))?);
                }
                let k = key.as_ref().expect("clé ouverte juste au-dessus");
                use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                results[i] = Some(match k.sign_digest(kind, &digest) {
                    Ok(sig) => ItemResult { ok: true, sig: B64.encode(sig), ..Default::default() },
                    Err(hr) => {
                        let text = crypt::hresult_text(hr);
                        let detail = pin_code(&text).map(|c| format!("{c} {text}")).unwrap_or_else(|| format!("NOT_SIGNED {text}"));
                        ItemResult { detail, ..Default::default() }
                    }
                });
            }
        }
    }

    // Programmes restants : un seul appel à signtool pour tout le lot.
    let mut tool_out = String::new();
    if let (Some(tool), false) = (&signtool, pending.is_empty()) {
        let files: Vec<&Path> = pending
            .iter()
            .filter_map(|&i| match &items[i] {
                Item::Authenticode(p) => Some(p.as_path()),
                Item::Data(_) => None,
            })
            .collect();
        tool_out = run_signtool(tool, &thumbprint, timestamp, &files);
        if let Some(code) = pin_code(&tool_out) {
            tool_out = format!("{code} {tool_out}");
        }
    }
    for i in pending {
        let Item::Authenticode(path) = &items[i] else { continue };
        results[i] = Some(match signed_by(path, &thumbprint) {
            Some(s) => done(s),
            None => {
                let detail = if tool_out.starts_with("PIN_") {
                    tool_out.clone()
                } else if let Some(stop) = pin_stop.as_ref().filter(|_| signtool.is_none()) {
                    stop.clone()
                } else {
                    format!("NOT_SIGNED {} {tool_out}", notes[i]).trim().to_string()
                };
                ItemResult { detail, ..Default::default() }
            }
        });
    }
    Ok(results.into_iter().map(Option::unwrap_or_default).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::types::KeyAlgorithm;

    /// Certificat de signature de code du coffre, exporté en PFX dans un dossier temporaire.
    fn pfx_profile(dir: &Path, algorithm: KeyAlgorithm) -> (KeyProfile, crate::vault::types::CertEntry) {
        let entry = crate::cert::CertBuilder { alias: "t".into(), algorithm, common_name: "Rusty Seal test".into(), valid_days: 30, ..Default::default() }.build().unwrap();
        let pfx = crate::signing::authenticode::build_pfx_with(&entry, "secret").unwrap();
        let path = dir.join("cle.pfx");
        std::fs::write(&path, pfx).unwrap();
        let mut profile = KeyProfile::new("t".into(), KeySource::PfxFile { path }, String::new());
        profile.timestamp_url.clear();
        (profile, entry)
    }

    #[test]
    fn pin_errors_are_recognised() {
        assert_eq!(pin_code("SignTool Error: 0x8010006E"), Some("PIN_CANCELLED"));
        assert_eq!(pin_code("0x800704C7"), Some("PIN_CANCELLED"));
        assert_eq!(pin_code("0x8010006C"), Some("PIN_BLOCKED"));
        assert_eq!(pin_code("0x8010006B"), Some("PIN_WRONG"));
        assert_eq!(pin_code("0x80070005"), None);
    }

    #[test]
    fn store_can_be_listed() {
        // Lecture seule du magasin de ce compte : jamais d'erreur, chaque ligne a une empreinte.
        let all = list_store().unwrap();
        for c in &all {
            assert_eq!(c.thumbprint.len(), 40, "{c:?}");
        }
        // Résumé sans données personnelles (ni sujet ni empreinte).
        let summary: Vec<(bool, &str, &str)> = all.iter().map(|c| (c.code_signing, c.algorithm.as_str(), c.not_after.get(..10).unwrap_or(""))).collect();
        eprintln!("{} certificat(s) avec clé : {summary:?}", all.len());
    }

    /// PFX de test : mauvais mot de passe refusé, puis script et `.sig` signés par Windows,
    /// la signature brute vérifiée avec la clé publique (RSA puis ECDSA).
    #[test]
    fn pfx_signs_scripts_and_data() {
        for algorithm in [KeyAlgorithm::Rsa2048, KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384] {
            let dir = tempfile::tempdir().unwrap();
            let (profile, entry) = pfx_profile(dir.path(), algorithm.clone());
            assert!(matches!(check(&profile, "faux"), Availability::Unavailable { reason: Reason::BadPassword, .. }));
            let Availability::Ready { cert_der, subject, .. } = check(&profile, "secret") else { panic!("clé indisponible") };
            assert!(subject.contains("Rusty Seal test"), "{subject}");
            let script = dir.path().join("a.ps1");
            std::fs::write(&script, "Write-Output 1\r\n").unwrap();
            let r = sign(&profile, "secret", &[Item::Authenticode(script.clone()), Item::Data(b"message".to_vec())]).unwrap();
            assert!(r[0].ok, "{algorithm:?} {}", r[0].detail);
            assert!(!r[0].timestamped);
            assert!(std::fs::read_to_string(&script).unwrap().contains("SIG # Begin signature block"));
            assert!(r[1].ok && !r[1].sig.is_empty(), "{}", r[1].detail);
            // Signature brute vérifiée comme un `.sig` de Rusty Seal.
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let sig = B64.decode(&r[1].sig).unwrap();
            let alg = super::super::algorithm_of(&cert_der).unwrap();
            assert!(crate::signing::do_verify(b"message", &sig, &entry.certificate_pem, &alg).is_ok(), "{alg}");
        }
    }
}
