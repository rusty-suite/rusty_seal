//! Certificats, clés et signatures par l'API de Windows (CryptoAPI, CNG, mssign32).
//!
//! Remplace les scripts PowerShell d'autrefois : lancer PowerShell depuis une application
//! fait réagir les antivirus. Toutes les poignées Windows sont enveloppées dans des types
//! qui les libèrent à leur destruction (`Store`, `Cert`, `Key`).
//!
//! La clé privée n'est jamais lue par Rusty Seal : Windows signe avec la clé (fichier PFX
//! chargé en mémoire, ou clé du magasin, jeton matériel compris) et demande lui-même le
//! PIN d'une carte.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PASSWORD, FILETIME};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertCreateCertificateContext, CertDuplicateCertificateContext, CertEnumCertificatesInStore, CertFreeCertificateContext,
    CertGetCertificateContextProperty, CertNameToStrW, CertOpenStore, CryptAcquireCertificatePrivateKey, NCryptFreeObject, NCryptSignHash, PFXImportCertStore,
    SignerFreeSignerContext, SignerSignEx2, BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, CALG_SHA_256, CERT_CONTEXT, CERT_KEY_CONTEXT_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID, CERT_NAME_STR_REVERSE_FLAG,
    CERT_NCRYPT_KEY_SPEC, CERT_SHA1_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CERT_X500_NAME_STR, CRYPT_ACQUIRE_CACHE_FLAG, CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_SILENT_FLAG, CRYPT_INTEGER_BLOB, HCERTSTORE, NCRYPT_KEY_HANDLE,
    PKCS12_ALWAYS_CNG_KSP, PKCS12_NO_PERSIST_KEY, PKCS_7_ASN_ENCODING, SIGNER_CERT, SIGNER_CERT_0, SIGNER_CERT_POLICY_CHAIN, SIGNER_CERT_STORE, SIGNER_CERT_STORE_INFO,
    SIGNER_CONTEXT, SIGNER_FILE_INFO, SIGNER_NO_ATTR, SIGNER_SIGNATURE_INFO, SIGNER_SIGNATURE_INFO_0, SIGNER_SUBJECT_FILE, SIGNER_SUBJECT_INFO, SIGNER_SUBJECT_INFO_0,
    SIGNER_TIMESTAMP_RFC3161, X509_ASN_ENCODING,
};

/// Encodage des certificats et des messages (toujours ces deux-là sous Windows).
const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

/// OID de SHA-256 : algorithme de l'empreinte demandée au serveur d'horodatage.
const SHA256_OID: &[u8] = b"2.16.840.1.101.3.4.2.1\0";

/// Chaîne terminée par un zéro, pour les fonctions « W ».
fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Code HRESULT lisible (« 0x8010006E »), utilisé dans les messages d'erreur et pour
/// reconnaître les causes liées au PIN.
pub fn hresult_text(hr: i32) -> String {
    format!("0x{:08X}", hr as u32)
}

/// Dernière erreur Windows sous forme de HRESULT (comme `HRESULT_FROM_WIN32`).
fn last_error_hr() -> i32 {
    // SAFETY : simple lecture de l'erreur du fil courant.
    let e = unsafe { GetLastError() };
    if e == 0 || (e as i32) < 0 {
        e as i32
    } else {
        ((e & 0xFFFF) | 0x8007_0000) as i32
    }
}

/// Magasin de certificats ouvert, fermé à la destruction.
pub struct Store(HCERTSTORE);

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY : poignée ouverte par CertOpenStore ou PFXImportCertStore.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

impl Store {
    /// Magasin « Personnel » de l'utilisateur ou de l'ordinateur, en lecture seule.
    fn personal(machine: bool) -> Option<Store> {
        let location = if machine { CERT_SYSTEM_STORE_LOCAL_MACHINE } else { CERT_SYSTEM_STORE_CURRENT_USER };
        let name = wide("My");
        // SAFETY : `name` vit pendant l'appel ; le magasin est fermé par Drop.
        let h = unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, location | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, name.as_ptr().cast()) };
        (!h.is_null()).then_some(Store(h))
    }

    /// Certificats du magasin (copies indépendantes du magasin).
    fn certs(&self) -> Vec<Cert> {
        let mut out = Vec::new();
        let mut prev: *mut CERT_CONTEXT = null_mut();
        loop {
            // SAFETY : CertEnumCertificatesInStore libère `prev` et renvoie le suivant ;
            // chaque certificat gardé est dupliqué (libéré par Drop de `Cert`).
            prev = unsafe { CertEnumCertificatesInStore(self.0, prev) };
            if prev.is_null() {
                break;
            }
            out.push(Cert(unsafe { CertDuplicateCertificateContext(prev) }));
        }
        out
    }
}

/// Certificats « Personnels » : de l'utilisateur d'abord, puis de l'ordinateur (même
/// ordre qu'avant). Un magasin illisible est ignoré.
pub fn personal_certs() -> Vec<Cert> {
    [false, true].into_iter().filter_map(Store::personal).flat_map(|s| s.certs()).collect()
}

/// Certificat du magasin personnel par son empreinte SHA-1 (casse ignorée).
pub fn find_by_thumbprint(thumbprint: &str) -> Option<Cert> {
    personal_certs().into_iter().find(|c| c.thumbprint().eq_ignore_ascii_case(thumbprint.trim()))
}

/// Certificat Windows (contexte), libéré à la destruction.
pub struct Cert(*const CERT_CONTEXT);

impl Drop for Cert {
    fn drop(&mut self) {
        // SAFETY : contexte dupliqué ou créé par nous.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

impl Cert {
    /// Certificat créé à partir de son encodage DER (sans clé privée).
    pub fn from_der(der: &[u8]) -> Option<Cert> {
        // SAFETY : Windows copie les octets dans le contexte créé.
        let c = unsafe { CertCreateCertificateContext(ENCODING, der.as_ptr(), der.len() as u32) };
        (!c.is_null()).then_some(Cert(c))
    }

    /// Encodage DER du certificat.
    pub fn der(&self) -> Vec<u8> {
        // SAFETY : contexte valide tant que `self` vit.
        unsafe { std::slice::from_raw_parts((*self.0).pbCertEncoded, (*self.0).cbCertEncoded as usize).to_vec() }
    }

    /// Empreinte SHA-1 en hexadécimal majuscule (comme la colonne « Empreinte » de Windows).
    pub fn thumbprint(&self) -> String {
        let mut hash = [0u8; 20];
        let mut len = hash.len() as u32;
        // SAFETY : tampon de 20 octets, taille passée.
        let ok = unsafe { CertGetCertificateContextProperty(self.0, CERT_SHA1_HASH_PROP_ID, hash.as_mut_ptr().cast(), &mut len) };
        if ok == 0 {
            return String::new();
        }
        hash[..len as usize].iter().map(|b| format!("{b:02X}")).collect()
    }

    /// Nom distinctif au format habituel de Windows et .NET (« CN=…, O=…, C=… »), le même
    /// que celui des profils enregistrés.
    fn name(&self, issuer: bool) -> String {
        // SAFETY : `pCertInfo` est valide pour un contexte valide ; deux appels (taille puis texte).
        unsafe {
            let info = (*self.0).pCertInfo;
            let blob: *const CRYPT_INTEGER_BLOB = if issuer { &(*info).Issuer } else { &(*info).Subject };
            let kind = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;
            let n = CertNameToStrW(ENCODING, blob, kind, null_mut(), 0);
            if n <= 1 {
                return String::new();
            }
            let mut buf = vec![0u16; n as usize];
            let n = CertNameToStrW(ENCODING, blob, kind, buf.as_mut_ptr(), n);
            String::from_utf16_lossy(&buf[..n.saturating_sub(1) as usize])
        }
    }

    pub fn subject(&self) -> String {
        self.name(false)
    }

    pub fn issuer(&self) -> String {
        self.name(true)
    }

    /// Fin de validité, en temps universel.
    pub fn not_after(&self) -> chrono::DateTime<chrono::Utc> {
        // SAFETY : `pCertInfo` est valide pour un contexte valide.
        let ft: FILETIME = unsafe { (*(*self.0).pCertInfo).NotAfter };
        filetime_utc(ft)
    }

    /// Windows connaît une clé privée pour ce certificat : clé enregistrée (fichier, carte
    /// ou jeton ; présence physique non vérifiée, comme `HasPrivateKey` de .NET) ou clé
    /// chargée en mémoire depuis un PFX.
    pub fn has_private_key(&self) -> bool {
        [CERT_KEY_PROV_INFO_PROP_ID, CERT_KEY_CONTEXT_PROP_ID].into_iter().any(|id| {
            let mut len = 0u32;
            // SAFETY : demande de taille seulement.
            unsafe { CertGetCertificateContextProperty(self.0, id, null_mut(), &mut len) != 0 }
        })
    }

    /// Clé privée du certificat, par CNG. `silent` : aucune fenêtre (fichier PFX) ; sinon
    /// Windows peut demander le PIN d'une carte.
    pub fn private_key(&self, silent: bool) -> Result<Key, i32> {
        let mut handle: usize = 0;
        let mut spec = 0u32;
        let mut must_free = 0;
        // CACHE : une clé de PFX chargée en mémoire n'existe que comme poignée attachée au
        // certificat (aucune clé enregistrée à rouvrir) ; sans ce drapeau Windows l'ignore.
        // La poignée reste alors à Windows (`must_free` faux).
        let flags = CRYPT_ACQUIRE_CACHE_FLAG | CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | if silent { CRYPT_ACQUIRE_SILENT_FLAG } else { 0 };
        // SAFETY : sorties locales ; la poignée est libérée par Drop de `Key` si demandé.
        let ok = unsafe { CryptAcquireCertificatePrivateKey(self.0, flags, null(), &mut handle, &mut spec, &mut must_free) };
        if ok == 0 {
            return Err(last_error_hr());
        }
        if spec != CERT_NCRYPT_KEY_SPEC {
            // Ne devrait pas arriver avec ONLY_NCRYPT ; une poignée CAPI ne serait pas utilisable ici.
            return Err(0x8009_0008u32 as i32); // NTE_BAD_ALGID
        }
        Ok(Key { handle, owned: must_free != 0 })
    }

    /// Signe le fichier (Authenticode intégré : programmes, bibliothèques, MSI, scripts
    /// PowerShell…) en SHA-256, chaîne de certificats incluse, horodatage RFC 3161 si
    /// `timestamp_url` n'est pas vide. Même API que `signtool`.
    pub fn sign_file(&self, path: &Path, timestamp_url: &str) -> Result<(), i32> {
        let file_name = wide(path.as_os_str());
        let ts = wide(timestamp_url.trim());
        let mut file = SIGNER_FILE_INFO { cbSize: std::mem::size_of::<SIGNER_FILE_INFO>() as u32, pwszFileName: file_name.as_ptr(), hFile: null_mut() };
        let mut index = 0u32;
        let subject = SIGNER_SUBJECT_INFO {
            cbSize: std::mem::size_of::<SIGNER_SUBJECT_INFO>() as u32,
            pdwIndex: &mut index,
            dwSubjectChoice: SIGNER_SUBJECT_FILE,
            Anonymous: SIGNER_SUBJECT_INFO_0 { pSignerFileInfo: &mut file },
        };
        let mut store_info = SIGNER_CERT_STORE_INFO {
            cbSize: std::mem::size_of::<SIGNER_CERT_STORE_INFO>() as u32,
            pSigningCert: self.0,
            // Chaîne jusqu'à l'autorité (racine exclue par Windows si elle est de confiance).
            dwCertPolicy: SIGNER_CERT_POLICY_CHAIN,
            hCertStore: null_mut(),
        };
        let cert = SIGNER_CERT {
            cbSize: std::mem::size_of::<SIGNER_CERT>() as u32,
            dwCertChoice: SIGNER_CERT_STORE,
            Anonymous: SIGNER_CERT_0 { pCertStoreInfo: &mut store_info },
            hwnd: null_mut(),
        };
        let signature = SIGNER_SIGNATURE_INFO {
            cbSize: std::mem::size_of::<SIGNER_SIGNATURE_INFO>() as u32,
            algidHash: CALG_SHA_256,
            dwAttrChoice: SIGNER_NO_ATTR,
            Anonymous: SIGNER_SIGNATURE_INFO_0 { pAttrAuthcode: null_mut() },
            psAuthenticated: null_mut(),
            psUnauthenticated: null_mut(),
        };
        let with_ts = !timestamp_url.trim().is_empty();
        let mut ctx: *mut SIGNER_CONTEXT = null_mut();
        // SAFETY : toutes les structures et chaînes vivent jusqu'au retour ; le contexte
        // renvoyé est libéré juste après.
        let hr = unsafe {
            SignerSignEx2(
                0,
                &subject,
                &cert,
                &signature,
                null(),
                if with_ts { SIGNER_TIMESTAMP_RFC3161 } else { 0 },
                if with_ts { SHA256_OID.as_ptr() } else { null() },
                if with_ts { ts.as_ptr() } else { null() },
                null(),
                null(),
                &mut ctx,
                null(),
                null(),
            )
        };
        if !ctx.is_null() {
            unsafe { SignerFreeSignerContext(ctx) };
        }
        if hr < 0 {
            Err(hr)
        } else {
            Ok(())
        }
    }
}

/// FILETIME (centaines de nanosecondes depuis 1601) en date UTC.
fn filetime_utc(ft: FILETIME) -> chrono::DateTime<chrono::Utc> {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    let secs = (ticks / 10_000_000) as i64 - 11_644_473_600;
    chrono::DateTime::from_timestamp(secs, 0).unwrap_or_default()
}

/// Clé privée CNG, libérée à la destruction si Windows nous l'a confiée.
pub struct Key {
    handle: NCRYPT_KEY_HANDLE,
    owned: bool,
}

impl Drop for Key {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY : poignée obtenue par CryptAcquireCertificatePrivateKey avec « à libérer ».
            unsafe { NCryptFreeObject(self.handle) };
        }
    }
}

/// Signature brute demandée à la clé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestSign {
    /// RSA PKCS#1 v1.5 sur une empreinte SHA-256.
    RsaSha256,
    /// ECDSA sur l'empreinte donnée (SHA-256 ou SHA-384) ; résultat r‖s (format IEEE P1363,
    /// le même que .NET), attendu par la vérification des `.sig`.
    Ecdsa,
}

impl Key {
    /// Signe une empreinte déjà calculée.
    pub fn sign_digest(&self, kind: DigestSign, digest: &[u8]) -> Result<Vec<u8>, i32> {
        let alg = wide("SHA256");
        let pad = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: alg.as_ptr() };
        let (info, flags): (*const core::ffi::c_void, u32) = match kind {
            DigestSign::RsaSha256 => (&pad as *const _ as *const _, BCRYPT_PAD_PKCS1),
            DigestSign::Ecdsa => (null(), 0),
        };
        let mut len = 0u32;
        // SAFETY : premier appel pour la taille, second pour la signature dans un tampon
        // de cette taille ; `pad` et `alg` vivent jusqu'au retour.
        unsafe {
            let hr = NCryptSignHash(self.handle, info, digest.as_ptr(), digest.len() as u32, null_mut(), 0, &mut len, flags);
            if hr < 0 {
                return Err(hr);
            }
            let mut sig = vec![0u8; len as usize];
            let hr = NCryptSignHash(self.handle, info, digest.as_ptr(), digest.len() as u32, sig.as_mut_ptr(), len, &mut len, flags);
            if hr < 0 {
                return Err(hr);
            }
            sig.truncate(len as usize);
            Ok(sig)
        }
    }
}

/// Fichier PFX chargé en mémoire : sa clé n'est jamais écrite sur le disque ni ajoutée au
/// magasin de Windows, et disparaît avec la valeur.
pub struct Pfx {
    // Ordre de destruction : le certificat avant son magasin.
    pub cert: Cert,
    _store: Store,
}

/// Échec d'ouverture d'un PFX.
#[derive(Debug, PartialEq, Eq)]
pub enum PfxError {
    BadPassword,
    /// Aucun certificat du fichier n'a de clé privée utilisable.
    NoKey,
    Other(String),
}

/// Ouvre un PFX/P12 avec son mot de passe et choisit le certificat qui porte la clé.
pub fn open_pfx(bytes: &[u8], password: &str) -> Result<Pfx, PfxError> {
    let blob = CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr() as *mut u8 };
    let pw = wide(password);
    let flags = PKCS12_NO_PERSIST_KEY | PKCS12_ALWAYS_CNG_KSP;
    // SAFETY : `blob` et `pw` vivent pendant l'appel ; le magasin est fermé par Drop.
    let mut h = unsafe { PFXImportCertStore(&blob, pw.as_ptr(), flags) };
    // Un PFX sans mot de passe peut avoir été chiffré avec un mot de passe NUL plutôt que vide.
    if h.is_null() && password.is_empty() {
        h = unsafe { PFXImportCertStore(&blob, null(), flags) };
    }
    if h.is_null() {
        // SAFETY : lecture de l'erreur du fil courant.
        let e = unsafe { GetLastError() };
        return Err(if e == ERROR_INVALID_PASSWORD { PfxError::BadPassword } else { PfxError::Other(hresult_text(last_error_hr())) });
    }
    let store = Store(h);
    let cert = store.certs().into_iter().find(|c| c.private_key(true).is_ok()).ok_or(PfxError::NoKey)?;
    Ok(Pfx { cert, _store: store })
}

