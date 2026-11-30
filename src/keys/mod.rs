//! Clés de signature externes : certificat du magasin Windows (dont les clés USB / jetons
//! matériels SafeNet, YubiKey…) ou fichier PFX/P12 (par exemple sur une clé USB).
//!
//! Contrairement aux certificats du coffre, la clé privée n'est jamais lue par Rusty
//! Seal : la signature est faite par Windows (CryptoAPI / CNG), qui demande lui-même le
//! PIN du jeton. Un profil de clé ne contient donc aucun secret (empreinte ou chemin du
//! fichier) : il est enregistré en clair, hors du coffre, et signer ne demande pas de
//! déverrouiller le coffre.
//!
//! Signature produite :
//! - programmes et scripts (exe, dll, msi, ps1…) : Authenticode intégré au fichier, avec
//!   horodatage, visible dans les propriétés Windows ;
//! - autres fichiers : signature détachée `.sig` habituelle de Rusty Seal.

// Sous Linux, seule la présence des profils est gérée (les clés passent par Windows) :
// états et causes construits par le code Windows ne sont pas tous utilisés.
#![cfg_attr(not(windows), allow(dead_code))]

pub mod job;
#[cfg(windows)]
mod powershell;

use crate::vault::types::SigningMetadata;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Fichier des profils de clé, dans le dossier de travail.
const FILE: &str = "signing_keys.toml";

/// Serveur d'horodatage par défaut (RFC 3161, gratuit, utilisé par signtool).
pub const DEFAULT_TIMESTAMP: &str = "http://timestamp.digicert.com";

/// Où se trouve la clé privée.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KeySource {
    /// Certificat du magasin « Personnel » de l'utilisateur (jeton USB compris).
    WindowsStore { thumbprint: String },
    /// Fichier PFX / P12 protégé par mot de passe.
    PfxFile { path: PathBuf },
}

/// Profil de signature par clé externe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyProfile {
    pub id: String,
    pub name: String,
    pub source: KeySource,
    /// Description du certificat choisi (sujet), pour l'affichage.
    #[serde(default)]
    pub subject: String,
    /// Serveur d'horodatage ; vide = sans horodatage.
    #[serde(default = "default_timestamp")]
    pub timestamp_url: String,
    #[serde(default)]
    pub metadata: SigningMetadata,
}

fn default_timestamp() -> String {
    DEFAULT_TIMESTAMP.into()
}

impl KeyProfile {
    pub fn new(name: String, source: KeySource, subject: String) -> Self {
        Self { id: uuid::Uuid::new_v4().to_string(), name, source, subject, timestamp_url: default_timestamp(), metadata: SigningMetadata::default() }
    }

    /// Un mot de passe est-il demandé avant de signer (fichier PFX) ?
    pub fn needs_password(&self) -> bool {
        matches!(self.source, KeySource::PfxFile { .. })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct KeyFile {
    #[serde(default)]
    profiles: Vec<KeyProfile>,
}

/// Lit les profils de clé ; un fichier illisible est sauvegardé à part, jamais perdu.
pub fn load(workdir: &Path) -> Vec<KeyProfile> {
    let path = workdir.join(FILE);
    let Ok(text) = std::fs::read_to_string(&path) else { return vec![] };
    match toml::from_str::<KeyFile>(&text) {
        Ok(f) => f.profiles,
        Err(e) => {
            log::error!("{FILE} illisible : {e}");
            crate::safe_io::backup_unreadable(&path);
            vec![]
        }
    }
}

pub fn save(workdir: &Path, profiles: &[KeyProfile]) -> std::io::Result<()> {
    let text = toml::to_string_pretty(&KeyFile { profiles: profiles.to_vec() }).map_err(std::io::Error::other)?;
    std::fs::create_dir_all(workdir)?;
    crate::safe_io::write_atomic(&workdir.join(FILE), text.as_bytes())
}

/// Fichiers qui reçoivent une signature Authenticode intégrée (programmes, installeurs,
/// pilotes, scripts PowerShell et Windows Script Host).
pub fn is_authenticode_target(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    matches!(
        ext.as_str(),
        "exe" | "dll" | "sys" | "ocx" | "drv" | "efi" | "scr" | "cpl" | "msi" | "msp" | "mst" | "cab" | "cat" | "ps1" | "psm1" | "psd1" | "ps1xml" | "vbs" | "js" | "wsf"
    )
}

/// Certificat proposé dans la liste du magasin Windows.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct StoreCert {
    pub thumbprint: String,
    pub subject: String,
    pub issuer: String,
    /// Date de fin, ISO 8601.
    pub not_after: String,
    /// Usage « signature de code » présent (EKU 1.3.6.1.5.5.7.3.3).
    pub code_signing: bool,
}

/// État d'une clé au moment de signer.
#[derive(Debug, Clone, PartialEq)]
pub enum Availability {
    /// Clé utilisable : certificat (DER) et sujet.
    Ready { cert_der: Vec<u8>, subject: String, not_after: String },
    /// Clé introuvable, mot de passe faux, certificat expiré… (clé de texte + détail).
    Unavailable { reason: Reason, detail: String },
}

/// Cause d'indisponibilité, traduite par l'interface (`keys.reason_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Certificat absent du magasin (jeton débranché, certificat supprimé).
    NotFound,
    /// Fichier PFX introuvable (clé USB débranchée ?).
    NoFile,
    BadPassword,
    /// Certificat présent mais sans clé privée accessible (jeton absent, PIN refusé…).
    NoKey,
    Expired,
    /// Fonction réservée à Windows.
    #[cfg_attr(windows, allow(dead_code))]
    Unsupported,
    Other,
}

impl Reason {
    pub fn key(self) -> &'static str {
        match self {
            Self::NotFound => "keys.reason_not_found",
            Self::NoFile => "keys.reason_no_file",
            Self::BadPassword => "keys.reason_bad_password",
            Self::NoKey => "keys.reason_no_key",
            Self::Expired => "keys.reason_expired",
            Self::Unsupported => "keys.reason_unsupported",
            Self::Other => "keys.reason_other",
        }
    }

    /// Code renvoyé par le script PowerShell.
    pub fn from_code(code: &str) -> Self {
        match code {
            "NOT_FOUND" => Self::NotFound,
            "NO_FILE" => Self::NoFile,
            "BAD_PASSWORD" => Self::BadPassword,
            "NO_KEY" => Self::NoKey,
            "EXPIRED" => Self::Expired,
            _ => Self::Other,
        }
    }
}

/// Certificats du magasin personnel qui ont une clé privée (jetons branchés compris),
/// ceux de signature de code en premier.
pub fn list_store() -> Result<Vec<StoreCert>, String> {
    #[cfg(windows)]
    return powershell::list_store();
    #[cfg(not(windows))]
    return Err("Windows".into());
}

/// Vérifie que la clé est là et utilisable, sans rien signer.
pub fn check(profile: &KeyProfile, password: &str) -> Availability {
    #[cfg(windows)]
    return powershell::check(profile, password);
    #[cfg(not(windows))]
    {
        let _ = (profile, password);
        Availability::Unavailable { reason: Reason::Unsupported, detail: String::new() }
    }
}

/// Étiquette d'algorithme du `.sig` d'après la clé publique du certificat
/// (« RSA 3072 », « ECDSA P-256 »), comprise par la vérification.
pub fn algorithm_of(cert_der: &[u8]) -> Option<String> {
    use x509_parser::prelude::*;
    use x509_parser::public_key::PublicKey;
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    match cert.public_key().parsed().ok()? {
        PublicKey::RSA(rsa) => Some(format!("RSA {}", rsa.key_size())),
        PublicKey::EC(ec) => match ec.key_size() {
            256 => Some("ECDSA P-256".into()),
            384 => Some("ECDSA P-384".into()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_round_trip_without_secret() {
        let dir = std::env::temp_dir().join(format!("rseal_keys_{}", uuid::Uuid::new_v4().simple()));
        let a = KeyProfile::new("Jeton".into(), KeySource::WindowsStore { thumbprint: "AB12".into() }, "CN=Moi".into());
        let b = KeyProfile::new("PFX".into(), KeySource::PfxFile { path: PathBuf::from("E:/cle.pfx") }, String::new());
        save(&dir, &[a.clone(), b.clone()]).unwrap();
        assert_eq!(load(&dir), vec![a.clone(), b.clone()]);
        let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(!text.to_lowercase().contains("password"));
        assert!(!a.needs_password() && b.needs_password());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unreadable_file_is_kept_aside() {
        let dir = std::env::temp_dir().join(format!("rseal_keys_bad_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(FILE), "profiles = 3").unwrap();
        assert!(load(&dir).is_empty());
        assert!(std::fs::read_dir(&dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains(".bak")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn authenticode_targets() {
        assert!(is_authenticode_target(Path::new("setup.EXE")));
        assert!(is_authenticode_target(Path::new("a.msi")));
        assert!(is_authenticode_target(Path::new("s.ps1")));
        assert!(!is_authenticode_target(Path::new("notes.pdf")));
    }

    #[test]
    fn algorithm_from_a_generated_certificate() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["test".into()]).unwrap().self_signed(&key).unwrap();
        assert_eq!(algorithm_of(cert.der()).as_deref(), Some("ECDSA P-256"));
    }
}
