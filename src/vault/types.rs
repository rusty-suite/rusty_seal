use std::collections::HashMap;
use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Zeroize)]
pub enum KeyAlgorithm {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    Rsa2048,
    Rsa4096,
    /// Taille des jetons matériels récents (Certum, SafeNet…) et minimum conseillé après 2030.
    Rsa3072,
    /// Très longue durée ; génération lente (plusieurs dizaines de secondes).
    Rsa8192,
}

impl KeyAlgorithm {
    /// Tous les types proposés à la création, du plus courant au plus spécialisé.
    /// (ECDSA P-521, Ed448 : non pris en charge par le moteur de signature `ring`.)
    pub const ALL: [KeyAlgorithm; 7] = [
        KeyAlgorithm::Rsa3072,
        KeyAlgorithm::Rsa2048,
        KeyAlgorithm::Rsa4096,
        KeyAlgorithm::Rsa8192,
        KeyAlgorithm::EcdsaP256,
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::Ed25519,
    ];

    pub fn is_rsa(&self) -> bool {
        matches!(self, Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096 | Self::Rsa8192)
    }

    pub fn rsa_bits(&self) -> Option<usize> {
        match self {
            Self::Rsa2048 => Some(2048),
            Self::Rsa3072 => Some(3072),
            Self::Rsa4096 => Some(4096),
            Self::Rsa8192 => Some(8192),
            _ => None,
        }
    }
}

impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519 => write!(f, "Ed25519"),
            Self::EcdsaP256 => write!(f, "ECDSA P-256"),
            Self::EcdsaP384 => write!(f, "ECDSA P-384"),
            Self::Rsa2048 => write!(f, "RSA 2048"),
            Self::Rsa4096 => write!(f, "RSA 4096"),
            Self::Rsa3072 => write!(f, "RSA 3072"),
            Self::Rsa8192 => write!(f, "RSA 8192"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertHistory {
    pub replaced_at: DateTime<Utc>,
    pub old_fingerprint: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CertEntry {
    pub alias: String,
    pub algorithm: KeyAlgorithm,
    pub certificate_pem: String,
    pub private_key_pkcs8_der_b64: String,
    pub fingerprint: String,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
    #[zeroize(skip)]
    pub expires_at: Option<DateTime<Utc>>,
    pub subject_cn: String,
    #[serde(default)]
    pub subject_email: String,
    #[zeroize(skip)]
    pub history: Vec<CertHistory>,
    /// D'où vient le certificat (affiché dans la liste) ; inconnu pour les coffres anciens.
    #[serde(default)]
    #[zeroize(skip)]
    pub origin: CertOrigin,
    /// Clé de signature externe dont c'est la clé publique (identifiant du profil de clé) :
    /// la clé privée reste sur la carte / dans Windows, le coffre garde le certificat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub key_profile: Option<String>,
}

/// Origine d'un certificat du coffre.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertOrigin {
    /// Coffre d'une version précédente : origine non enregistrée.
    #[default]
    Unknown,
    /// Généré par Rusty Seal.
    Created,
    /// Importé d'un fichier texte (Base64, « PEM » : .pem, .crt, souvent .cer).
    Pem,
    /// Importé d'un fichier binaire (« DER » : .der, souvent .cer).
    Der,
    /// Clé publique d'une clé matérielle (carte, Certum, magasin Windows).
    Hardware,
    /// Clé publique d'un fichier PFX / P12 (la clé privée reste dans le fichier).
    Pfx,
}

impl CertOrigin {
    /// Libellé court de la liste (clé de langue).
    pub fn key(self) -> &'static str {
        match self {
            CertOrigin::Unknown => "cert.origin_unknown",
            CertOrigin::Created => "cert.origin_created",
            CertOrigin::Pem => "cert.origin_pem",
            CertOrigin::Der => "cert.origin_der",
            CertOrigin::Hardware => "cert.origin_hardware",
            CertOrigin::Pfx => "cert.origin_pfx",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SigningMetadata {
    pub version: String,
    pub author: String,
    pub description: String,
    pub build_date: String,
    pub source_url: String,
    pub custom: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub cert_alias: String,
    #[serde(default)]
    pub cert_aliases: Vec<String>,
    pub default_metadata: SigningMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultData {
    pub version: u32,
    pub certificates: HashMap<String, CertEntry>,
    pub profiles: HashMap<String, Profile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub auto_lock_minutes: u64,
    pub warn_expiry_days: Vec<u64>,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            warn_expiry_days: vec![30, 7, 1],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRecord {
    pub name: String,
    pub path: PathBuf,
}
