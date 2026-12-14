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
mod native;

use crate::vault::types::SigningMetadata;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Fichier des profils de clé, dans le dossier de travail.
const FILE: &str = "signing_keys.toml";

/// Serveur d'horodatage par défaut (RFC 3161, gratuit, utilisé par signtool).
pub const DEFAULT_TIMESTAMP: &str = "http://timestamp.digicert.com";

/// Serveur d'horodatage de Certum (recommandé avec un certificat Certum).
pub const CERTUM_TIMESTAMP: &str = "http://time.certum.pl";

/// Valeur `CN=` d'un nom distinctif (« CN=Jean, O=Société » → « Jean ») ; à défaut `O=`,
/// sinon le texte complet.
pub fn common_name(dn: &str) -> String {
    let parts = split_dn(dn);
    let pick = |k: &str| parts.iter().find(|(key, _)| key.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
    pick("CN").or_else(|| pick("O")).unwrap_or_else(|| dn.trim().to_string())
}

/// Découpe un nom distinctif en (clé, valeur), guillemets et virgules échappées compris.
fn split_dn(dn: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let (mut cur, mut quoted, mut escaped) = (String::new(), false, false);
    let mut push = |cur: &mut String| {
        if let Some((k, v)) = cur.split_once('=') {
            out.push((k.trim().to_string(), v.trim().trim_matches('"').to_string()));
        }
        cur.clear();
    };
    for c in dn.chars() {
        match c {
            _ if escaped => {
                cur.push(c);
                escaped = false;
            }
            '\\' => escaped = true,
            '"' => quoted = !quoted,
            ',' | '+' if !quoted => push(&mut cur),
            _ => cur.push(c),
        }
    }
    push(&mut cur);
    out
}

/// signtool.exe du kit de développement de Windows (la version la plus récente), ou du PATH.
pub fn find_signtool() -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for base in ["ProgramFiles(x86)", "ProgramFiles"] {
        let Some(pf) = std::env::var_os(base) else { continue };
        let bin = PathBuf::from(pf).join(r"Windows Kits\10\bin");
        if let Ok(entries) = std::fs::read_dir(&bin) {
            for e in entries.flatten() {
                for arch in ["x64", "x86"] {
                    let p = e.path().join(arch).join("signtool.exe");
                    if p.is_file() {
                        found.push(p);
                    }
                }
            }
        }
        let direct = bin.join(r"x64\signtool.exe");
        if direct.is_file() {
            found.push(direct);
        }
    }
    // Dossiers de version (10.0.19041.0…) triés : le plus récent en dernier.
    found.sort();
    found.pop().or_else(|| {
        std::env::var_os("PATH").and_then(|path| std::env::split_paths(&path).map(|d| d.join("signtool.exe")).find(|p| p.is_file()))
    })
}

/// Logiciels qui déverrouillent une clé de signature (carte, signature en ligne), installés
/// sur cet ordinateur : (nom affiché, programme).
pub fn key_software() -> Vec<(String, PathBuf)> {
    let candidates: &[(&str, &str)] = &[
        ("proCertum CardManager", r"Certum\proCertum CardManager\proCertumCardManager.exe"),
        ("SimplySign Desktop", r"Certum\SimplySign Desktop\SimplySignDesktop.exe"),
        ("SafeNet Authentication Client", r"SafeNet\Authentication\SAC\x64\SACTools.exe"),
    ];
    let mut out = Vec::new();
    for (name, rel) in candidates {
        for base in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(pf) = std::env::var_os(base) {
                let p = PathBuf::from(pf).join(rel);
                if p.is_file() && !out.iter().any(|(n, _): &(String, PathBuf)| n == name) {
                    out.push((name.to_string(), p));
                }
            }
        }
    }
    out
}

/// Certificat émis par Certum (Asseco) : carte cryptographique (proCertum CardManager) ou
/// signature en ligne SimplySign (carte virtuelle). Les deux passent par le magasin Windows.
pub fn is_certum(issuer: &str) -> bool {
    let i = issuer.to_ascii_lowercase();
    i.contains("certum") || i.contains("asseco")
}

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
    /// Type de la clé (« RSA 3072 », « ECDSA P-256 ») : une carte peut porter plusieurs
    /// paires de clés, ce libellé aide à choisir la bonne.
    #[serde(default)]
    pub algorithm: String,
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
    /// PIN de la carte : saisie annulée, PIN faux, PIN bloqué.
    PinCancelled,
    PinWrong,
    PinBlocked,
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
            Self::PinCancelled => "keys.reason_pin_cancelled",
            Self::PinWrong => "keys.reason_pin_wrong",
            Self::PinBlocked => "keys.reason_pin_blocked",
            Self::Unsupported => "keys.reason_unsupported",
            Self::Other => "keys.reason_other",
        }
    }

    /// Code d'erreur (`NOT_FOUND`, `PIN_…`) renvoyé par la signature native (`native.rs`).
    pub fn from_code(code: &str) -> Self {
        match code {
            "NOT_FOUND" => Self::NotFound,
            "NO_FILE" => Self::NoFile,
            "BAD_PASSWORD" => Self::BadPassword,
            "NO_KEY" => Self::NoKey,
            "EXPIRED" => Self::Expired,
            "PIN_CANCELLED" => Self::PinCancelled,
            "PIN_WRONG" => Self::PinWrong,
            "PIN_BLOCKED" => Self::PinBlocked,
            _ => Self::Other,
        }
    }
}

/// Certificats du magasin personnel qui ont une clé privée (jetons branchés compris),
/// ceux de signature de code en premier.
pub fn list_store() -> Result<Vec<StoreCert>, String> {
    #[cfg(windows)]
    return native::list_store();
    #[cfg(not(windows))]
    return Err("Windows".into());
}

/// Jours avant l'expiration à partir desquels le renouvellement est signalé.
pub const EXPIRY_WARNING_DAYS: i64 = 30;

/// Certificat renouvelé pour un profil du magasin Windows : même titulaire (sujet), autre
/// empreinte, encore valable, le plus récent. Au renouvellement, le fournisseur écrit un
/// nouveau certificat sur la clé matérielle (nouvelle empreinte) : le profil pointe encore
/// vers l'ancien, introuvable ou expiré ; ce certificat le remplace en un clic.
/// `today` : date du jour au format ISO (`AAAA-MM-JJ`).
pub fn renewal_for<'a>(profile: &KeyProfile, store: &'a [StoreCert], today: &str) -> Option<&'a StoreCert> {
    let KeySource::WindowsStore { thumbprint } = &profile.source else { return None };
    let subject = profile.subject.trim();
    if subject.is_empty() {
        return None;
    }
    store
        .iter()
        .filter(|c| !c.thumbprint.eq_ignore_ascii_case(thumbprint))
        .filter(|c| c.subject.trim().eq_ignore_ascii_case(subject))
        .filter(|c| c.not_after.get(..10).unwrap_or(&c.not_after) >= today)
        // Usage « signature de code » d'abord, puis la date de fin la plus lointaine.
        .max_by(|a, b| (a.code_signing, &a.not_after).cmp(&(b.code_signing, &b.not_after)))
}

/// Jours restants avant `not_after` (ISO 8601), ou None si la date est illisible.
pub fn days_left(not_after: &str, today: chrono::NaiveDate) -> Option<i64> {
    let end = chrono::NaiveDate::parse_from_str(not_after.get(..10)?, "%Y-%m-%d").ok()?;
    Some((end - today).num_days())
}

/// Vérifie que la clé est là et utilisable, sans rien signer.
pub fn check(profile: &KeyProfile, password: &str) -> Availability {
    #[cfg(windows)]
    return native::check(profile, password);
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
    fn distinguished_names_are_shortened() {
        assert_eq!(common_name("CN=Open Source Developer Alec, O=Open Source Developer, C=CH"), "Open Source Developer Alec");
        assert_eq!(common_name(r#"CN="Dupont, Jean", O=Société"#), "Dupont, Jean");
        assert_eq!(common_name("O=Seulement l'organisation, C=FR"), "Seulement l'organisation");
        assert_eq!(common_name("texte libre"), "texte libre");
    }

    #[test]
    fn certum_issuers_are_recognized() {
        assert!(is_certum("CN=Certum Code Signing 2021 CA, O=Asseco Data Systems S.A., C=PL"));
        assert!(is_certum("CN=Certum Trusted Network CA"));
        assert!(!is_certum("CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1"));
    }

    fn cert(thumb: &str, subject: &str, not_after: &str, code_signing: bool) -> StoreCert {
        StoreCert { thumbprint: thumb.into(), subject: subject.into(), issuer: "CA".into(), not_after: not_after.into(), code_signing, algorithm: String::new() }
    }

    #[test]
    fn renewed_certificate_is_found() {
        let p = KeyProfile::new("Clé".into(), KeySource::WindowsStore { thumbprint: "AAA".into() }, "CN=Open Source Dev".into());
        let store = vec![
            cert("AAA", "CN=Open Source Dev", "2026-01-01T00:00:00", true),
            cert("BBB", "CN=Open Source Dev", "2027-06-01T00:00:00", true),
            cert("CCC", "CN=Open Source Dev", "2028-01-01T00:00:00", false),
            cert("DDD", "CN=Quelqu'un d'autre", "2029-01-01T00:00:00", true),
            cert("EEE", "CN=Open Source Dev", "2025-01-01T00:00:00", true),
        ];
        assert_eq!(renewal_for(&p, &store, "2026-12-01").map(|c| c.thumbprint.as_str()), Some("BBB"));
        // Rien de plus récent : aucun renouvellement proposé.
        assert!(renewal_for(&p, &store[..1], "2026-12-01").is_none());
        // Profil PFX : non concerné.
        let pfx = KeyProfile::new("F".into(), KeySource::PfxFile { path: "a.pfx".into() }, "CN=Open Source Dev".into());
        assert!(renewal_for(&pfx, &store, "2026-12-01").is_none());
    }

    #[test]
    fn days_left_counts_calendar_days() {
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
        assert_eq!(days_left("2026-12-31T23:59:59", today), Some(30));
        assert_eq!(days_left("2026-11-30", today), Some(-1));
        assert_eq!(days_left("?", today), None);
    }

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
