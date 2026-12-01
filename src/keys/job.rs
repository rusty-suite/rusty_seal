//! Signature d'un lot de fichiers avec une clé externe (voir `keys`), dans un fil séparé.
//! Même résultat que `signing::run_sign_job` (compteurs, paires, journal d'audit), pour
//! que la fenêtre de signature rapide affiche le bilan de la même façon.

use super::{Availability, KeyProfile};
use crate::signing::format::{SignatureFile, SIGNER_ID, SIG_FILE_VERSION};
use crate::signing::{hash_file, prepare_target, sidecar_path, SignJobResult};
use crate::vault::types::SigningMetadata;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Réglages du lot (les mêmes que pour les certificats du coffre).
pub struct Options {
    pub out_dir: Option<PathBuf>,
    pub overwrite: bool,
    pub create_copy: bool,
    pub copy_prefix: String,
}

fn audit(file: &std::path::Path, alias: &str, hash: Option<String>, error: Option<String>) -> crate::audit::AuditEntry {
    let ok = error.is_none();
    crate::audit::AuditEntry::new(
        crate::audit::AuditAction::Sign,
        "operator".into(),
        hash,
        Some(file.file_name().unwrap_or_default().to_string_lossy().to_string()),
        Some(alias.to_string()),
        error,
        ok,
    )
}

/// Vérifie la clé, puis signe tous les fichiers en un seul appel (un seul PIN).
/// `reason_text` traduit une cause d'indisponibilité pour le bilan.
pub fn run(
    files: &[PathBuf],
    profile: &KeyProfile,
    password: &str,
    meta: SigningMetadata,
    opts: &Options,
    progress: &Arc<AtomicUsize>,
    reason_text: &dyn Fn(super::Reason, &str) -> String,
) -> SignJobResult {
    let mut result = SignJobResult { ok_count: 0, skipped: 0, errors: vec![], pairs: vec![], audit_entries: vec![] };
    let alias = profile.name.clone();

    // 1. La clé est-elle là ? (jeton branché, fichier présent, mot de passe correct)
    let (cert_der, _subject) = match super::check(profile, password) {
        Availability::Ready { cert_der, subject, .. } => (cert_der, subject),
        Availability::Unavailable { reason, detail } => {
            result.errors.push(reason_text(reason, &detail));
            progress.store(files.len(), Ordering::Relaxed);
            return result;
        }
    };
    let cert_pem = pem::encode(&pem::Pem::new("CERTIFICATE", cert_der.clone()));
    let fingerprint = crate::cert::cert_fingerprint(&cert_pem).unwrap_or_default();
    let algorithm = super::algorithm_of(&cert_der);

    // 2. Préparation : copies éventuelles, messages canoniques des `.sig`.
    #[cfg_attr(not(windows), allow(dead_code))]
    enum Prepared {
        Authenticode { original: PathBuf, target: PathBuf },
        Sidecar { original: PathBuf, target: PathBuf, sig_path: PathBuf, sig: SignatureFile },
    }
    let mut prepared = vec![];
    for file in files {
        let target = match prepare_target(file, &opts.out_dir, opts.create_copy, &opts.copy_prefix) {
            Ok(t) => t,
            Err(e) => {
                result.errors.push(e);
                progress.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        if super::is_authenticode_target(&target) {
            prepared.push(Prepared::Authenticode { original: file.clone(), target });
            continue;
        }
        let sig_path = sidecar_path(file, &target, &opts.out_dir, opts.create_copy);
        if sig_path.exists() && !opts.overwrite && !opts.create_copy {
            result.skipped += 1;
            progress.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let Some(algorithm) = algorithm.clone() else {
            result.errors.push(format!("{}: {}", file.display(), reason_text(super::Reason::Other, "algorithm")));
            progress.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let file_hash = match hash_file(&target) {
            Ok(h) => h,
            Err(e) => {
                result.errors.push(format!("{}: {e}", file.display()));
                progress.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        let sig = SignatureFile {
            version: SIG_FILE_VERSION,
            signer: SIGNER_ID.into(),
            algorithm,
            cert_alias: alias.clone(),
            cert_fingerprint: fingerprint.clone(),
            file_hash,
            file_name: target.file_name().unwrap_or_default().to_string_lossy().to_string(),
            signed_at: chrono::Utc::now(),
            metadata: meta.clone(),
            signature_b64: String::new(),
            certificate_pem: cert_pem.clone(),
        };
        prepared.push(Prepared::Sidecar { original: file.clone(), target, sig_path, sig });
    }
    if prepared.is_empty() {
        return result;
    }

    // 3. Signature du lot par Windows.
    #[cfg(windows)]
    {
        use super::powershell::{sign, Item};
        let items: Vec<Item> = prepared
            .iter()
            .map(|p| match p {
                Prepared::Authenticode { target, .. } => Item::Authenticode(target.clone()),
                Prepared::Sidecar { target, sig, .. } => Item::Data(target.clone(), sig.canonical_message()),
            })
            .collect();
        match sign(profile, password, &items) {
            Err((reason, detail)) => {
                result.errors.push(reason_text(reason, &detail));
                for p in &prepared {
                    if let (true, Prepared::Authenticode { target, .. } | Prepared::Sidecar { target, .. }) = (opts.create_copy, p) {
                        std::fs::remove_file(target).ok();
                    }
                }
            }
            Ok(replies) => {
                for (p, r) in prepared.into_iter().zip(replies) {
                    match p {
                        Prepared::Authenticode { original, target } => {
                            if r.ok {
                                if !r.timestamped && !profile.timestamp_url.trim().is_empty() {
                                    // Signature valable, mais seulement jusqu'à l'expiration du certificat.
                                    log::warn!("{} signé sans horodatage (serveur injoignable)", target.display());
                                }
                                result.ok_count += 1;
                                result.pairs.push((target.clone(), target.clone()));
                                result.audit_entries.push(audit(&target, &alias, None, None));
                            } else {
                                // « PIN_… détail » : cause traduite (saisie annulée, PIN faux…).
                                let code = r.detail.split_whitespace().next().unwrap_or_default();
                                let reason = super::Reason::from_code(code);
                                let shown = if code.starts_with("PIN_") { reason_text(reason, "") } else { r.detail.clone() };
                                result.errors.push(format!("{}: {shown}", original.display()));
                                result.audit_entries.push(audit(&target, &alias, None, Some(r.detail.clone())));
                                if opts.create_copy {
                                    std::fs::remove_file(&target).ok();
                                }
                            }
                        }
                        Prepared::Sidecar { original, target, sig_path, mut sig } => {
                            let written = if r.ok {
                                sig.signature_b64 = r.sig.clone();
                                crate::safe_io::write_atomic(&sig_path, sig.to_json_pretty().as_bytes()).map_err(|e| e.to_string())
                            } else {
                                Err(r.detail.clone())
                            };
                            match written {
                                Ok(()) => {
                                    result.ok_count += 1;
                                    result.audit_entries.push(audit(&target, &alias, Some(sig.file_hash.clone()), None));
                                    result.pairs.push((target, sig_path));
                                }
                                Err(e) => {
                                    result.errors.push(format!("{}: {e}", original.display()));
                                    result.audit_entries.push(audit(&target, &alias, None, Some(e)));
                                    if opts.create_copy {
                                        std::fs::remove_file(&target).ok();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    progress.store(files.len(), Ordering::Relaxed);
    result
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::keys::{KeyProfile, KeySource};

    /// Bout en bout avec un certificat de test du magasin (créé puis supprimé) : lot
    /// mixte, `.sig` vérifié par Rusty Seal, script signé Authenticode. Modifie le
    /// magasin de l'utilisateur : `cargo test -- --ignored job_end_to_end`.
    #[test]
    #[ignore]
    fn job_end_to_end() {
        let mk = r#"$c = New-SelfSignedCertificate -Subject 'CN=Rusty Seal job test' -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072; $c.Thumbprint"#;
        let out = crate::proc::command("powershell").args(["-NoProfile", "-Command", mk]).output().unwrap();
        let thumb = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mut profile = KeyProfile::new("Jeton test".into(), KeySource::WindowsStore { thumbprint: thumb.clone() }, String::new());
        profile.timestamp_url.clear();
        let dir = std::env::temp_dir().join(format!("rseal_job_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let (doc, script, exe) = (dir.join("notes.txt"), dir.join("outil.ps1"), dir.join("programme.exe"));
        // Vrai programme (copie de l'exécutable de test, non signé comme les programmes de la
        // suite) : signature Authenticode intégrée au fichier.
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        std::fs::write(&doc, "contenu").unwrap();
        std::fs::write(&script, "Write-Output 1
").unwrap();
        let opts = Options { out_dir: None, overwrite: true, create_copy: false, copy_prefix: "[Signed]".into() };
        let progress = Arc::new(AtomicUsize::new(0));
        let r = run(&[doc.clone(), script.clone(), exe.clone()], &profile, "", SigningMetadata::default(), &opts, &progress, &|r, d| format!("{r:?} {d}"));
        // Relu par Windows avant la suppression du certificat de test : signataire attendu.
        let seen = crate::viewer::inspect(&[exe.clone(), script.clone()]);
        let del = format!(r"Remove-Item -LiteralPath 'Cert:\CurrentUser\My\{thumb}'");
        crate::proc::command("powershell").args(["-NoProfile", "-Command", &del]).output().unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(r.ok_count, 3);
        for (path, found) in &seen {
            match found {
                crate::viewer::FileCerts::Authenticode { signer: Some(c), .. } => {
                    assert!(c.subject.contains("Rusty Seal job test"), "{path:?} : {}", c.subject);
                }
                other => panic!("{path:?} non signé : {other:?}"),
            }
        }
        let v = crate::signing::verify_signature(&doc, &crate::signing::sig_path_for(&doc)).unwrap();
        assert!(v.is_valid(), "{}", v.message());
        assert!(std::fs::read_to_string(&script).unwrap().contains("SIG # Begin signature block"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
