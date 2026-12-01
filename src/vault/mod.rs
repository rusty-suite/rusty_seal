pub mod crypto;
pub mod types;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Instant;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;

use zeroize::Zeroize;
use crate::error::{AppError, Result};
use crypto::*;
use types::*;

pub struct Vault {
    pub path: PathBuf,
    data: Option<VaultData>,
    key: Option<VaultKey>,
    last_activity: Option<Instant>,
    pub config: VaultConfig,
}

impl Vault {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            data: None,
            key: None,
            last_activity: None,
            config: VaultConfig::default(),
        }
    }

    pub fn is_locked(&self) -> bool {
        self.key.is_none()
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn tick_auto_lock(&mut self) {
        if self.config.auto_lock_minutes == 0 {
            return;
        }
        if let Some(t) = self.last_activity {
            if t.elapsed().as_secs() >= self.config.auto_lock_minutes * 60 {
                self.lock();
            }
        }
    }

    pub fn touch(&mut self) {
        self.last_activity = Some(Instant::now());
    }

    pub fn lock(&mut self) {
        if let Some(k) = &self.key {
            munlock_bytes(k.0.as_ptr(), KEY_LEN);
        }
        self.key = None;
        self.data = None;
        self.last_activity = None;
    }

    pub fn create(&mut self, password: &str, keyfile: Option<&[u8]>) -> Result<()> {
        let salt = random_salt();
        let key = derive_key(password.as_bytes(), &salt, keyfile)?;

        let data = VaultData {
            version: 1,
            certificates: Default::default(),
            profiles: Default::default(),
        };

        let mut payload = serde_json::to_vec(&data)?;
        let compressed = gz_compress(&payload)?;
        payload.zeroize();
        let (ct, nonce) = encrypt_aes_gcm(&compressed, &key)?;

        self.write_file(&salt, &nonce, &ct)?;
        set_vault_permissions(&self.path);

        self.data = Some(data);
        self.key = Some(key);
        if let Some(k) = &self.key {
            mlock_bytes(k.0.as_ptr(), KEY_LEN);
        }
        self.last_activity = Some(Instant::now());
        Ok(())
    }

    pub fn unlock(&mut self, password: &str, keyfile: Option<&[u8]>) -> Result<()> {
        let (salt, nonce, ct) = self.read_file()?;
        let key = derive_key(password.as_bytes(), &salt, keyfile)?;
        let data: VaultData = {
            let mut compressed = decrypt_aes_gcm(&ct, &key, &nonce)?;
            let mut payload = gz_decompress(&compressed)?;
            let data = serde_json::from_slice(&payload)?;
            compressed.zeroize();
            payload.zeroize();
            data
        };

        self.data = Some(data);
        self.key = Some(key);
        if let Some(k) = &self.key {
            mlock_bytes(k.0.as_ptr(), KEY_LEN);
        }
        self.last_activity = Some(Instant::now());
        Ok(())
    }


    fn write_file(&self, salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN], ct: &[u8]) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = vec![];
        out.extend_from_slice(VAULT_MAGIC);
        out.push(VAULT_VERSION);
        out.extend_from_slice(salt);
        out.extend_from_slice(nonce);
        out.extend_from_slice(ct);
        // Atomique : une coupure en cours d'écriture ne doit pas tronquer le coffre.
        crate::safe_io::write_atomic(&self.path, &out)?;
        Ok(())
    }

    fn read_file(&self) -> Result<([u8; SALT_LEN], [u8; NONCE_LEN], Vec<u8>)> {
        let raw = std::fs::read(&self.path)
            .map_err(|_| AppError::Vault("errors.vault_read".into()))?;

        let min_len = 4 + 1 + SALT_LEN + NONCE_LEN + 1;
        if raw.len() < min_len {
            return Err(AppError::Vault("errors.vault_corrupted".into()));
        }
        if &raw[..4] != VAULT_MAGIC {
            return Err(AppError::Vault("errors.vault_bad_magic".into()));
        }
        let _version = raw[4];
        let offset = 5;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&raw[offset..offset + SALT_LEN]);
        let offset = offset + SALT_LEN;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&raw[offset..offset + NONCE_LEN]);
        let offset = offset + NONCE_LEN;
        let ct = raw[offset..].to_vec();

        Ok((salt, nonce, ct))
    }

    pub fn data(&self) -> Result<&VaultData> {
        self.data.as_ref().ok_or_else(|| AppError::Vault("errors.vault_locked".into()))
    }

    pub fn data_mut(&mut self) -> Result<&mut VaultData> {
        self.data.as_mut().ok_or_else(|| AppError::Vault("errors.vault_locked".into()))
    }

    pub fn add_certificate(&mut self, entry: CertEntry) -> Result<()> {
        let alias = entry.alias.clone();
        self.data_mut()?.certificates.insert(alias, entry);
        self.save_internal()
    }

    /// Nom libre à partir de `base` : `base`, puis `base (2)`, `base (3)`… Un certificat
    /// importé sous un nom déjà pris ne remplace jamais l'existant.
    pub fn unique_alias(&self, base: &str) -> Result<String> {
        let certs = &self.data()?.certificates;
        let base = if base.trim().is_empty() { "certificat" } else { base.trim() };
        if !certs.contains_key(base) {
            return Ok(base.to_string());
        }
        Ok((2..).map(|i| format!("{base} ({i})")).find(|n| !certs.contains_key(n)).unwrap_or_else(|| base.to_string()))
    }

    /// Ajoute sous un nom libre (voir `unique_alias`) ; renvoie le nom retenu.
    pub fn add_certificate_unique(&mut self, mut entry: CertEntry) -> Result<String> {
        entry.alias = self.unique_alias(&entry.alias)?;
        let alias = entry.alias.clone();
        self.add_certificate(entry)?;
        Ok(alias)
    }

    /// Renomme un certificat ; les profils qui l'utilisent suivent le nouveau nom.
    pub fn rename_certificate(&mut self, old: &str, new: &str) -> Result<()> {
        let new = new.trim();
        if new.is_empty() {
            return Err(AppError::Vault("errors.cert_name_empty".into()));
        }
        if new == old {
            return Ok(());
        }
        let data = self.data_mut()?;
        if data.certificates.contains_key(new) {
            return Err(AppError::Vault("errors.cert_name_taken".into()));
        }
        let Some(mut entry) = data.certificates.remove(old) else {
            return Err(AppError::Vault("errors.cert_not_found".into()));
        };
        entry.alias = new.to_string();
        data.certificates.insert(new.to_string(), entry);
        for p in data.profiles.values_mut() {
            if p.cert_alias == old {
                p.cert_alias = new.to_string();
            }
            for a in p.cert_aliases.iter_mut().filter(|a| a.as_str() == old) {
                *a = new.to_string();
            }
        }
        self.save_internal()
    }

    /// Enregistre le coffre après une modification faite par `data_mut`.
    pub fn save(&mut self) -> Result<()> {
        self.save_internal()
    }

    pub fn remove_certificate(&mut self, alias: &str) -> Result<()> {
        self.data_mut()?.certificates.remove(alias);
        self.save_internal()
    }

    pub fn add_profile(&mut self, profile: Profile) -> Result<()> {
        let id = profile.id.clone();
        self.data_mut()?.profiles.insert(id, profile);
        self.save_internal()
    }

    pub fn remove_profile(&mut self, id: &str) -> Result<()> {
        self.data_mut()?.profiles.remove(id);
        self.save_internal()
    }

    pub fn certificates(&self) -> Result<Vec<&CertEntry>> {
        Ok(self.data()?.certificates.values().collect())
    }

    pub fn profiles(&self) -> Result<Vec<&Profile>> {
        Ok(self.data()?.profiles.values().collect())
    }

    pub fn get_cert(&self, alias: &str) -> Result<&CertEntry> {
        self.data()?
            .certificates
            .get(alias)
            .ok_or_else(|| AppError::Vault(format!("errors.cert_not_found|{}", alias)))
    }

    fn save_internal(&mut self) -> Result<()> {
        let key = self.key.as_ref().ok_or_else(|| AppError::Vault("errors.vault_locked".into()))?;
        let data = self.data.as_ref().ok_or_else(|| AppError::Vault("errors.vault_no_data".into()))?;

        let mut payload = serde_json::to_vec(data)?;
        let compressed = gz_compress(&payload)?;
        payload.zeroize();

        let (orig_salt, _, _) = self.read_file().unwrap_or_else(|_| {
            let s = crypto::random_salt();
            let n = crypto::random_nonce();
            (s, n, vec![])
        });

        let (ct, nonce) = encrypt_aes_gcm(&compressed, key)?;
        self.write_file(&orig_salt, &nonce, &ct)?;
        self.touch();
        Ok(())
    }

    pub fn expiring_certs(&self, warn_days: &[u64]) -> Vec<(&CertEntry, u64)> {
        let now = chrono::Utc::now();
        let max_days = warn_days.iter().max().copied().unwrap_or(30);
        let Ok(data) = self.data() else { return vec![] };

        data.certificates
            .values()
            .filter_map(|c| {
                let exp = c.expires_at?;
                let days = (exp - now).num_days();
                if days >= 0 && days as u64 <= max_days {
                    Some((c, days as u64))
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn export_encrypted(&self, dest: &Path, password: &str) -> Result<()> {
        if self.is_locked() {
            return Err(AppError::Vault("errors.unlock_before_export".into()));
        }
        let raw = std::fs::read(&self.path)?;
        let salt = random_salt();
        let key = derive_key(password.as_bytes(), &salt, None)?;
        let (ct, nonce) = encrypt_aes_gcm(&raw, &key)?;

        let mut out = vec![];
        out.extend_from_slice(b"RSVX"); // export magic
        out.push(1u8);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);

        std::fs::write(dest, &out)?;
        Ok(())
    }

    pub fn import_encrypted(src: &Path, dest_vault_path: &Path, password: &str) -> Result<()> {
        let raw = std::fs::read(src)?;
        if raw.len() < 5 + SALT_LEN + NONCE_LEN {
            return Err(AppError::Vault("errors.export_invalid".into()));
        }
        if &raw[..4] != b"RSVX" {
            return Err(AppError::Vault("errors.export_not_rusty".into()));
        }
        let offset = 5;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&raw[offset..offset + SALT_LEN]);
        let offset = offset + SALT_LEN;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&raw[offset..offset + NONCE_LEN]);
        let offset = offset + NONCE_LEN;
        let ct = &raw[offset..];

        let key = derive_key(password.as_bytes(), &salt, None)?;
        let vault_bytes = decrypt_aes_gcm(ct, &key, &nonce)?;

        if let Some(parent) = dest_vault_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Un coffre déjà présent à cet emplacement est conservé en copie avant remplacement.
        if dest_vault_path.is_file() {
            crate::safe_io::backup_unreadable(dest_vault_path);
        }
        crate::safe_io::write_atomic(dest_vault_path, &vault_bytes)?;
        set_vault_permissions(dest_vault_path);
        Ok(())
    }

    pub fn change_password(&mut self, _old_pw: &str, new_pw: &str, keyfile: Option<&[u8]>) -> Result<()> {
        if self.is_locked() {
            return Err(AppError::Vault("errors.vault_locked".into()));
        }
        let data = self.data.clone().ok_or_else(|| AppError::Vault("errors.vault_no_data".into()))?;

        let salt = crypto::random_salt();
        let new_key = derive_key(new_pw.as_bytes(), &salt, keyfile)?;

        let payload = serde_json::to_vec(&data)?;
        let compressed = gz_compress(&payload)?;
        let (ct, nonce) = encrypt_aes_gcm(&compressed, &new_key)?;
        self.write_file(&salt, &nonce, &ct)?;
        self.key = Some(new_key);
        Ok(())
    }
}

fn gz_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

fn gz_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(target_os = "windows")]
fn set_vault_permissions(path: &Path) {
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_default();
    if user.is_empty() { return; }
    let identity = if domain.is_empty() {
        user
    } else {
        format!("{}\\{}", domain, user)
    };
    crate::proc::command("icacls")
        .args([
            path.to_string_lossy().as_ref(),
            "/inheritance:r",
            "/grant:r",
            &format!("{}:(F)", identity),
        ])
        .output()
        .ok();
}

#[cfg(not(target_os = "windows"))]
fn set_vault_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

fn mlock_bytes(ptr: *const u8, len: usize) {
    #[cfg(unix)]
    unsafe {
        extern "C" { fn mlock(addr: *const core::ffi::c_void, len: usize) -> core::ffi::c_int; }
        mlock(ptr as _, len);
    }
    #[cfg(windows)]
    unsafe {
        extern "system" { fn VirtualLock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32; }
        VirtualLock(ptr as _, len);
    }
}

fn munlock_bytes(ptr: *const u8, len: usize) {
    #[cfg(unix)]
    unsafe {
        extern "C" { fn munlock(addr: *const core::ffi::c_void, len: usize) -> core::ffi::c_int; }
        munlock(ptr as _, len);
    }
    #[cfg(windows)]
    unsafe {
        extern "system" { fn VirtualUnlock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32; }
        VirtualUnlock(ptr as _, len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_names_never_overwrite_and_renaming_follows_profiles() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::new(d.path().join("r.rsvc"));
        v.create("motdepasse-solide", None).unwrap();
        let mk = |alias: &str| crate::cert::CertBuilder { alias: alias.into(), algorithm: crate::vault::types::KeyAlgorithm::EcdsaP256, common_name: "Essai".into(), ..Default::default() }.build().unwrap();
        assert_eq!(v.add_certificate_unique(mk("DRE")).unwrap(), "DRE");
        assert_eq!(v.add_certificate_unique(mk("DRE")).unwrap(), "DRE (2)");
        assert_eq!(v.certificates().unwrap().len(), 2, "le premier n'est pas remplacé");
        v.add_profile(Profile { id: "p".into(), name: "P".into(), cert_alias: "DRE".into(), cert_aliases: vec!["DRE".into()], default_metadata: Default::default() }).unwrap();
        v.rename_certificate("DRE", "DRE société").unwrap();
        let p = v.profiles().unwrap()[0].clone();
        assert_eq!(p.cert_alias, "DRE société");
        assert_eq!(p.cert_aliases, vec!["DRE société".to_string()]);
        assert!(v.rename_certificate("DRE société", "DRE (2)").is_err(), "nom déjà pris");
        assert!(v.rename_certificate("DRE société", "  ").is_err());
    }

    /// Écrit un coffre tel que les versions précédentes le produisaient : charge utile JSON
    /// sans les champs ajoutés plus tard (`cert_aliases`, `subject_email`).
    fn ancien_coffre(path: &Path, password: &str) {
        let json = r#"{"version":1,"certificates":{"Ancien":{"alias":"Ancien","algorithm":"Ed25519",
            "certificate_pem":"PEM-FIXTURE","private_key_pkcs8_der_b64":"S0VZ","fingerprint":"AA:BB",
            "created_at":"2024-01-02T03:04:05Z","expires_at":null,"subject_cn":"Test","history":[]}},
            "profiles":{"p1":{"id":"p1","name":"Profil","cert_alias":"Ancien",
            "default_metadata":{"version":"1","author":"a","description":"d","build_date":"","source_url":"","custom":{}}}}}"#;
        let salt = random_salt();
        let key = derive_key(password.as_bytes(), &salt, None).unwrap();
        let compressed = gz_compress(json.as_bytes()).unwrap();
        let (ct, nonce) = encrypt_aes_gcm(&compressed, &key).unwrap();
        Vault::new(path.to_path_buf()).write_file(&salt, &nonce, &ct).unwrap();
    }

    #[test]
    fn un_coffre_des_versions_precedentes_s_ouvre_sans_perte() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("old.rsvc");
        ancien_coffre(&path, "mot-de-passe-test");
        let before = std::fs::read(&path).unwrap();
        let mut v = Vault::new(path.clone());
        v.unlock("mot-de-passe-test", None).unwrap();
        // Ouvrir ne réécrit rien.
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let data = v.data.as_ref().unwrap();
        let c = &data.certificates["Ancien"];
        assert_eq!(c.certificate_pem, "PEM-FIXTURE");
        assert_eq!(c.private_key_pkcs8_der_b64, "S0VZ");
        assert_eq!(c.subject_email, "");
        assert_eq!(data.profiles["p1"].cert_alias, "Ancien");
        assert!(data.profiles["p1"].cert_aliases.is_empty());
        // Mauvais mot de passe : refus, fichier intact.
        let mut w = Vault::new(path.clone());
        assert!(w.unlock("faux", None).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn changer_le_mot_de_passe_conserve_les_certificats() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("c.rsvc");
        ancien_coffre(&path, "ancien-mdp");
        let mut v = Vault::new(path.clone());
        v.unlock("ancien-mdp", None).unwrap();
        v.change_password("ancien-mdp", "nouveau-mdp", None).unwrap();
        let mut w = Vault::new(path.clone());
        w.unlock("nouveau-mdp", None).unwrap();
        assert_eq!(w.data.as_ref().unwrap().certificates["Ancien"].fingerprint, "AA:BB");
        assert!(!d.path().join("c.rsvc.tmp").exists());
    }

    #[test]
    fn importer_sur_un_coffre_existant_en_garde_une_copie() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src.rsvc");
        ancien_coffre(&src, "mdp-src");
        let mut v = Vault::new(src.clone());
        v.unlock("mdp-src", None).unwrap();
        let export = d.path().join("export.rsvx");
        v.export_encrypted(&export, "mdp-export").unwrap();
        let dest = d.path().join("dest.rsvc");
        std::fs::write(&dest, b"coffre existant").unwrap();
        Vault::import_encrypted(&export, &dest, "mdp-export").unwrap();
        let baks: Vec<_> = std::fs::read_dir(d.path()).unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("dest.rsvc.bak-"))
            .collect();
        assert_eq!(baks.len(), 1);
        assert_eq!(std::fs::read(baks[0].path()).unwrap(), b"coffre existant");
    }
}
