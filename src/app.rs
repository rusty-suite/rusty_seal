use std::path::PathBuf;

use egui::Color32;

use crate::audit::AuditLog;
use crate::i18n::Lang;
use crate::signing::VerifyResult;
use crate::ui::theme;
use crate::vault::types::{KeyAlgorithm, Profile, SigningMetadata, VaultRecord};
use crate::vault::Vault;

#[derive(Debug)]
pub struct NewCertForm {
    pub alias: String,
    pub algorithm: KeyAlgorithm,
    pub common_name: String,
    pub org: String,
    pub country: String,
    pub email: String,
    pub valid_days: u32,
    /// Date de délivrance (`AAAA-MM-JJ`) et d'expiration : la durée en jours se calcule
    /// à partir des deux, et inversement.
    pub start_date: String,
    pub end_date: String,
}

impl NewCertForm {
    /// Début de validité choisi ; None = maintenant (date du jour ou date illisible).
    pub fn not_before(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        let d = chrono::NaiveDate::parse_from_str(self.start_date.trim(), "%Y-%m-%d").ok()?;
        (d != chrono::Utc::now().date_naive()).then(|| d.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc())
    }
}

impl Default for KeyAlgorithm {
    fn default() -> Self { Self::Ed25519 }
}

impl Default for NewCertForm {
    fn default() -> Self {
        Self {
            alias: String::new(),
            algorithm: KeyAlgorithm::Ed25519,
            common_name: String::new(),
            org: String::new(),
            country: "US".into(),
            email: String::new(),
            valid_days: 365,
            start_date: today_iso(),
            end_date: add_days_iso(&today_iso(), 365),
        }
    }
}

/// Fichier qui retient le dossier des nouveaux coffres (une ligne : le chemin).
const VAULT_DIR_FILE: &str = "vault_dir.txt";

fn load_vault_dir(workdir: &std::path::Path) -> Option<std::path::PathBuf> {
    let text = std::fs::read_to_string(workdir.join(VAULT_DIR_FILE)).ok()?;
    let p = std::path::PathBuf::from(text.trim());
    (!text.trim().is_empty()).then_some(p)
}

impl AppState {
    /// Fichiers à signer : en signature rapide, sans ceux qui portent déjà une signature
    /// (sauf demande contraire) ; ailleurs, toute la sélection.
    pub fn files_to_sign(&self, context: BgSignContext) -> Vec<PathBuf> {
        if context != BgSignContext::QuickSign {
            return self.sign_files.clone();
        }
        self.sign_files
            .iter()
            .filter(|f| self.sign_resign.contains(f) || !self.sign_already.iter().any(|(p, _)| p == *f))
            .cloned()
            .collect()
    }

    /// Dossier proposé pour un nouveau coffre.
    pub fn vault_default_dir(&self) -> std::path::PathBuf {
        self.vault_dir.clone().unwrap_or_else(|| self.workdir.clone())
    }

    /// Change (ou oublie avec None) le dossier des nouveaux coffres, et l'enregistre.
    pub fn set_vault_dir(&mut self, dir: Option<std::path::PathBuf>) {
        let file = self.workdir.join(VAULT_DIR_FILE);
        let r = match &dir {
            Some(d) => std::fs::write(&file, d.display().to_string()),
            None => std::fs::remove_file(&file).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }),
        };
        if let Err(e) = r {
            log::warn!("Dossier des coffres non enregistré : {e}");
        }
        self.vault_dir = dir;
    }
}

/// Ouvre un dossier dans l'explorateur de fichiers du système (par le kit : sous Windows,
/// `ShellExecuteW` comme un double-clic, sans lancer `explorer.exe`).
pub fn open_in_file_manager(dir: &std::path::Path) {
    let _ = std::fs::create_dir_all(dir);
    rusty_ui::open_path(&dir.to_string_lossy());
}

pub fn today_iso() -> String {
    chrono::Utc::now().date_naive().format("%Y-%m-%d").to_string()
}

/// `date` + `days`, au format `AAAA-MM-JJ` (date du jour si `date` est illisible).
pub fn add_days_iso(date: &str, days: u32) -> String {
    let d = chrono::NaiveDate::parse_from_str(date.trim(), "%Y-%m-%d").unwrap_or_else(|_| chrono::Utc::now().date_naive());
    (d + chrono::Duration::days(days as i64)).format("%Y-%m-%d").to_string()
}

/// Jours entre deux dates `AAAA-MM-JJ` (au moins 1), ou None si l'une est illisible.
pub fn days_between_iso(start: &str, end: &str) -> Option<u32> {
    let a = chrono::NaiveDate::parse_from_str(start.trim(), "%Y-%m-%d").ok()?;
    let b = chrono::NaiveDate::parse_from_str(end.trim(), "%Y-%m-%d").ok()?;
    Some((b - a).num_days().clamp(1, 36_500) as u32)
}

// ── Background task infrastructure ──────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BgCertContext { CertPanel, QuickSignInline }

pub struct BgCertGen {
    pub rx: std::sync::mpsc::Receiver<crate::error::Result<crate::vault::types::CertEntry>>,
    pub label: String,
    pub context: BgCertContext,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BgSignContext { SignPanel, QuickSign }

pub struct BgSign {
    pub rx: std::sync::mpsc::Receiver<crate::signing::SignJobResult>,
    pub progress: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pub total: usize,
    pub context: BgSignContext,
}

// ── Tab ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tab {
    Vault,
    Certificates,
    Profiles,
    Sign,
    Verify,
    /// Lecteur de certificats (un ou plusieurs fichiers).
    Viewer,
    Audit,
}

pub struct AppState {
    pub lang: Lang,
    pub vault: Vault,
    pub audit: AuditLog,

    // Multi-vault registry
    pub vault_registry: Vec<VaultRecord>,
    pub vault_registry_path: PathBuf,
    pub active_vault_idx: usize,

    // Vault UI
    pub pw_input: String,
    pub pw_confirm: String,
    pub keyfile_path: Option<PathBuf>,
    pub chpw_old: String,
    pub chpw_new: String,
    pub chpw_confirm: String,
    pub export_pw: String,

    // Multi-vault UI
    pub show_add_vault_form: bool,
    pub new_vault_name: String,
    pub delete_target_idx: Option<usize>,
    pub delete_confirm_code: Option<String>,
    pub delete_confirm_input: String,
    pub rename_target_idx: Option<usize>,
    pub rename_name_input: String,

    // Cert UI
    pub selected_cert: Option<String>,
    pub new_cert: NewCertForm,
    pub import_cert_alias: String,
    pub confirm_delete_cert: Option<String>,

    // Profile UI
    pub selected_profile: Option<String>,
    pub edit_profile: Option<Profile>,
    pub custom_key_input: String,
    pub custom_val_input: String,

    // Sign UI
    pub sign_files: Vec<PathBuf>,
    pub sign_filter: String,
    pub sign_selected_profile: Option<String>,
    pub sign_cert_alias: String,
    pub sign_meta: SigningMetadata,

    // Verify UI
    pub verify_binary: Option<PathBuf>,
    /// Lecteur de certificats : fichiers lus, résultats, lecture en cours.
    pub viewer_files: Vec<PathBuf>,
    pub viewer_results: Vec<(PathBuf, crate::viewer::FileCerts)>,
    pub viewer_rx: Option<std::sync::mpsc::Receiver<Vec<(PathBuf, crate::viewer::FileCerts)>>>,
    pub verify_sig: Option<PathBuf>,
    pub verify_result: Option<VerifyResult>,

    // Audit UI
    pub audit_filter: String,

    // Global status
    pub status_msg: Option<(String, Color32)>,
    pub status_timer: f32,

    // Tab navigation requested from within a panel
    pub pending_tab_switch: Option<Tab>,

    /// Dossier de travail (coffres, audit, langues, réglages).
    pub workdir: std::path::PathBuf,
    /// Clés de signature externes (jeton USB, magasin Windows, PFX), hors coffre.
    pub keys: crate::ui::key_panel::KeyUi,

    // Sign output options
    pub sign_output_dir: Option<std::path::PathBuf>,
    /// Dossier où les nouveaux coffres sont créés (None = dossier de données du programme).
    pub vault_dir: Option<std::path::PathBuf>,
    pub sign_overwrite_sig: bool,

    // Quick Sign mode (launched via --sign CLI / context menu)
    pub quick_sign_mode: bool,
    pub quick_sign_done: Option<(usize, usize)>, // (signed, skipped)
    pub quick_sign_signed_paths: Vec<(std::path::PathBuf, std::path::PathBuf)>,
    pub quick_sign_errors: Vec<String>,
    /// Certificats relus dans les fichiers signés (page de résultat).
    pub quick_sign_inspect: Vec<(PathBuf, crate::viewer::FileCerts)>,
    pub quick_sign_inspect_rx: Option<std::sync::mpsc::Receiver<Vec<(PathBuf, crate::viewer::FileCerts)>>>,
    /// Signature rapide : fichiers déjà signés (chemin, signataire), non signés à nouveau.
    pub sign_already: Vec<(PathBuf, String)>,
    /// Fichiers déjà signés que l'utilisateur veut quand même signer à nouveau.
    pub sign_resign: Vec<PathBuf>,
    /// Liste de fichiers dont les signatures existantes ont été lues (ou sont en lecture).
    pub sign_existing_for: Vec<PathBuf>,
    pub sign_existing_rx: Option<std::sync::mpsc::Receiver<Vec<(PathBuf, crate::viewer::FileCerts)>>>,
    // Remembers the profile active when an incompatibility was detected,
    // so we can offer to create a similar profile with the new compatible cert.
    pub sign_profile_before_compat_change: Option<String>,
    pub close_requested: bool,
    pub quick_sign_show_create_cert: bool,
    // (cert_alias, profile_id): offer to add newly-created inline cert to active profile
    pub quick_sign_offer_add_cert_to_profile: Option<(String, String)>,
    // When true: copy the original file and sign the copy (prefix set by lang key)
    pub sign_create_copy: bool,

    // Background tasks
    pub bg_cert_gen: Option<BgCertGen>,
    pub bg_sign: Option<BgSign>,
    /// Pending cert gen result - consumed by the panel that started the task.
    pub bg_cert_result: Option<(BgCertContext, crate::error::Result<crate::vault::types::CertEntry>)>,
    /// Pending sign result - consumed by the panel that started the task.
    pub bg_sign_result: Option<(BgSignContext, crate::signing::SignJobResult)>,
}

impl AppState {
    pub fn new(
        lang: Lang,
        vault: Vault,
        audit: AuditLog,
        vault_registry: Vec<VaultRecord>,
        vault_registry_path: PathBuf,
        active_vault_idx: usize,
        workdir: PathBuf,
    ) -> Self {
        let vault_dir = load_vault_dir(&workdir);
        Self {
            lang,
            vault,
            audit,
            vault_registry,
            vault_registry_path,
            active_vault_idx,
            pw_input: String::new(),
            pw_confirm: String::new(),
            keyfile_path: None,
            chpw_old: String::new(),
            chpw_new: String::new(),
            chpw_confirm: String::new(),
            export_pw: String::new(),
            show_add_vault_form: false,
            new_vault_name: String::new(),
            delete_target_idx: None,
            delete_confirm_code: None,
            delete_confirm_input: String::new(),
            rename_target_idx: None,
            rename_name_input: String::new(),
            selected_cert: None,
            new_cert: NewCertForm::default(),
            import_cert_alias: String::new(),
            confirm_delete_cert: None,
            selected_profile: None,
            edit_profile: None,
            custom_key_input: String::new(),
            custom_val_input: String::new(),
            sign_files: vec![],
            sign_filter: String::new(),
            sign_selected_profile: None,
            sign_cert_alias: String::new(),
            sign_meta: SigningMetadata::default(),
            verify_binary: None,
            viewer_files: Vec::new(),
            viewer_results: Vec::new(),
            viewer_rx: None,
            verify_sig: None,
            verify_result: None,
            audit_filter: String::new(),
            status_msg: None,
            status_timer: 0.0,
            pending_tab_switch: None,
            keys: crate::ui::key_panel::KeyUi::load(&workdir),
            workdir,
            sign_output_dir: None,
            vault_dir,
            sign_overwrite_sig: true,
            quick_sign_mode: false,
            quick_sign_done: None,
            quick_sign_signed_paths: vec![],
            quick_sign_inspect: Vec::new(),
            quick_sign_inspect_rx: None,
            sign_already: Vec::new(),
            sign_resign: Vec::new(),
            sign_existing_for: Vec::new(),
            sign_existing_rx: None,
            quick_sign_errors: vec![],
            sign_profile_before_compat_change: None,
            close_requested: false,
            quick_sign_show_create_cert: false,
            quick_sign_offer_add_cert_to_profile: None,
            sign_create_copy: false,
            bg_cert_gen: None,
            bg_sign: None,
            bg_cert_result: None,
            bg_sign_result: None,
        }
    }
}

pub fn save_vault_registry(path: &std::path::Path, registry: &[VaultRecord]) {
    if let Ok(json) = serde_json::to_string_pretty(registry) {
        // Écriture atomique : une coupure ne laisse pas un registre tronqué.
        crate::safe_io::write_atomic(path, json.as_bytes()).ok();
    }
}

/// Lit le registre des coffres enregistrés. Les entrées lisibles sont gardées une à une ;
/// si le fichier (ou une entrée) est illisible, une copie `.bak-<date>` est conservée avant
/// que le registre ne soit réécrit, et son chemin est renvoyé pour avertir l'utilisateur.
pub fn load_vault_registry_checked(path: &std::path::Path) -> (Vec<VaultRecord>, Vec<PathBuf>) {
    let Ok(text) = std::fs::read_to_string(path) else { return (Vec::new(), Vec::new()) };
    let mut backups = Vec::new();
    let items = match serde_json::from_str::<Vec<serde_json::Value>>(&text) {
        Ok(v) => v,
        Err(e) => {
            log::error!("vaults.json illisible : {e}");
            backups.extend(crate::safe_io::backup_unreadable(path));
            return (Vec::new(), backups);
        }
    };
    let mut records = Vec::new();
    let mut skipped = false;
    for item in items {
        match serde_json::from_value::<VaultRecord>(item) {
            Ok(r) => records.push(r),
            Err(e) => {
                log::error!("entrée de vaults.json ignorée : {e}");
                skipped = true;
            }
        }
    }
    if skipped {
        backups.extend(crate::safe_io::backup_unreadable(path));
    }
    (records, backups)
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    #[test]
    fn registre_d_une_version_precedente_se_relit_a_l_identique() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("vaults.json");
        // Format écrit depuis la v0.2.0 : liste de { name, path }.
        std::fs::write(&p, r#"[{"name":"Perso","path":"C:/x/perso.rsvc"},{"name":"Pro","path":"/data/pro.rsvc"}]"#).unwrap();
        let (r, b) = load_vault_registry_checked(&p);
        assert!(b.is_empty());
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].name, "Perso");
        assert_eq!(r[1].path, PathBuf::from("/data/pro.rsvc"));
        save_vault_registry(&p, &r);
        let (again, _) = load_vault_registry_checked(&p);
        assert_eq!(again.len(), 2);
        assert_eq!(again[0].path, PathBuf::from("C:/x/perso.rsvc"));
    }

    #[test]
    fn registre_illisible_est_copie_avant_toute_reecriture() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("vaults.json");
        std::fs::write(&p, "[{ pas du json").unwrap();
        let (r, b) = load_vault_registry_checked(&p);
        assert!(r.is_empty());
        assert_eq!(b.len(), 1);
        assert_eq!(std::fs::read_to_string(&b[0]).unwrap(), "[{ pas du json");
    }

    #[test]
    fn une_entree_invalide_n_enleve_pas_les_autres() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("vaults.json");
        std::fs::write(&p, r#"[{"name":"A","path":"a.rsvc"},{"name":"B"}]"#).unwrap();
        let (r, b) = load_vault_registry_checked(&p);
        assert_eq!(r.len(), 1);
        assert_eq!(b.len(), 1);
    }
}

// ── Application (charte Rusty Suite) ────────────────────────────────────────

use rusty_core::settings::CommonSettings;
use rusty_core::update::{self, Release, UpdateStatus};
use rusty_ui::rusty_logo::{Logo, LogoAnim};
use rusty_ui::{self as ui, ChromeAction, Tone};
use std::sync::mpsc::{self, Receiver};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const LICENSE: &str = env!("CARGO_PKG_LICENSE");
const REPOSITORY: &str = "https://github.com/rusty-suite/rusty_seal";

/// Agent HTTP générique (jamais d'information personnelle).
pub fn user_agent() -> String {
    format!("{}/{VERSION}", crate::workdir::APP_ID)
}

/// Réglages persistants (langue, menu réduit, mises à jour).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub common: CommonSettings,
}

/// Sections du menu latéral (Paramètres est le rouage de la barre d'outils, charte 01).
const SECTIONS: [Tab; 7] = [Tab::Vault, Tab::Certificates, Tab::Profiles, Tab::Sign, Tab::Verify, Tab::Viewer, Tab::Audit];

fn section_icon(tab: Tab) -> &'static str {
    match tab {
        Tab::Vault => ui::icons::SHIELD,
        Tab::Certificates => ui::icons::FILE,
        Tab::Profiles => ui::icons::FOLDER,
        Tab::Sign => ui::icons::CHECK,
        Tab::Verify => ui::icons::SEARCH,
        Tab::Viewer => ui::icons::phosphor::CERTIFICATE,
        Tab::Audit => ui::icons::LOG,
    }
}

fn section_key(tab: Tab) -> &'static str {
    match tab {
        Tab::Vault => "tab.vault",
        Tab::Certificates => "tab.certs",
        Tab::Profiles => "tab.profiles",
        Tab::Sign => "tab.sign",
        Tab::Verify => "tab.verify",
        Tab::Viewer => "tab.viewer",
        Tab::Audit => "tab.audit",
    }
}

pub struct RustySealApp {
    state: AppState,
    current_tab: Tab,
    settings: Settings,
    logo: Logo,
    /// Logo de 16 px du bandeau de progression : garde son statut final 1 s (charte, 04).
    task_logo: Logo,
    toasts: ui::Toasts,
    zones: ui::Zones,
    show_language: bool,
    show_about: bool,
    /// Fenêtre Paramètres (fenêtre commune de la charte, au-dessus de l'écran courant).
    show_settings: bool,
    show_update: bool,
    online: Option<bool>,
    net_rx: Option<Receiver<bool>>,
    lang_rx: Option<Receiver<Result<usize, String>>>,
    update: Option<Release>,
    update_rx: Option<Receiver<UpdateStatus>>,
    /// Vrai quand la vérification en cours vient du bouton « Vérifier maintenant » (résultat à afficher).
    manual_check: bool,
    install_rx: Option<Receiver<Result<(), String>>>,
    args_rx: Receiver<Vec<String>>,
    had_bg_task: bool,
}

impl RustySealApp {
    pub fn new(cc: &eframe::CreationContext<'_>, state: AppState, initial_tab: Tab, settings: Settings, args_rx: Receiver<Vec<String>>, rolled_back: Option<String>) -> Self {
        theme::apply(&cc.egui_ctx);
        // Clic droit déjà inscrit : chemin du programme et libellé remis à jour.
        let tr = state.lang.clone();
        std::thread::spawn(move || {
            crate::ui::settings_panel::refresh_context_menu(&tr);
            crate::explorer::refresh(&tr);
        });
        let mut logo = Logo::new(LogoAnim::Encrypt);
        logo.play_launch(0.0);
        let mut app = Self {
            state,
            current_tab: initial_tab,
            settings,
            logo,
            task_logo: Logo::new(LogoAnim::Encrypt),
            toasts: ui::Toasts::default(),
            zones: ui::Zones::default(),
            show_language: false,
            show_about: false,
            show_settings: false,
            show_update: false,
            online: None,
            net_rx: Some(rusty_core::net::check_in_background(user_agent())),
            lang_rx: None,
            update: None,
            update_rx: None,
            manual_check: false,
            install_rx: None,
            args_rx,
            had_bg_task: false,
        };
        app.apply_texts(&cc.egui_ctx);
        if let Some(v) = rolled_back {
            let core = app.state.lang.core();
            let text = core.tf("kit.update_restored_text", &[("version", &v)]);
            app.toasts.push(Tone::Warning, core.t("kit.update_restored"), text);
        }
        app
    }

    fn apply_texts(&self, ctx: &egui::Context) {
        let core = self.state.lang.core().clone();
        ui::set_texts(ctx, ui::KitTexts::from_lookup(|k| core.t(k)));
    }

    fn save_settings(&self) {
        if let Err(e) = rusty_core::settings::save(&self.state.workdir, &self.settings) {
            log::warn!("Réglages non enregistrés : {e}");
        }
    }

    fn set_language(&mut self, ctx: &egui::Context, stem: String) {
        self.settings.common.language = stem;
        self.save_settings();
        self.reload_language(ctx);
    }

    fn reload_language(&mut self, ctx: &egui::Context) {
        self.state.lang = Lang::load(&self.state.workdir, &self.settings.common.language);
        self.apply_texts(ctx);
    }

    /// Tâches de fond : réseau, langues distantes, mises à jour, autre instance.
    fn poll_background(&mut self, ctx: &egui::Context) {
        if let Some(online) = self.net_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.net_rx = None;
            self.online = Some(online);
            if online {
                let (dir, ua) = (self.state.workdir.clone(), user_agent());
                let (tx, rx) = mpsc::channel();
                std::thread::spawn(move || {
                    let _ = tx.send(rusty_core::lang::refresh_remote(crate::workdir::APP_ID, crate::i18n::PACKS, &dir, &ua));
                });
                self.lang_rx = Some(rx);
                if self.settings.common.check_updates {
                    self.start_update_check(false);
                }
            }
        }
        if let Some(Ok(n)) = self.lang_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.lang_rx = None;
            if n > 0 {
                self.reload_language(ctx);
            }
        }
        if let Some(result) = self.update_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.update_rx = None;
            let manual = std::mem::take(&mut self.manual_check);
            let core = self.state.lang.core().clone();
            match result {
                UpdateStatus::Available(release) => {
                    self.update = Some(release);
                    // Vérification manuelle : ouvre directement le flux d'installation existant.
                    if manual {
                        self.show_update = true;
                    }
                }
                UpdateStatus::UpToDate => {
                    if manual {
                        self.toasts.push(Tone::Success, core.t("kit.update_up_to_date"), "");
                    }
                }
                // Message discret, jamais bloquant (charte 09).
                UpdateStatus::RateLimited => {
                    self.toasts.push(Tone::Warning, core.t("kit.update_rate_limited"), "");
                }
                UpdateStatus::Failed(e) => {
                    log::warn!("Vérification des mises à jour impossible : {e}");
                    if manual {
                        self.toasts.push(Tone::Error, core.t("kit.update_failed"), e);
                    }
                }
            }
        }
        if let Some(result) = self.install_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.install_rx = None;
            match result {
                Ok(()) => {
                    if let Ok(exe) = std::env::current_exe() {
                        let _ = crate::proc::command(exe).spawn();
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(e) => {
                    self.show_update = false;
                    self.toasts.push(Tone::Error, self.state.lang.core().t("kit.update_failed"), e);
                }
            }
        }
        // Clic droit « Signer » sur d'autres fichiers pendant que la fenêtre est ouverte,
        // ou double-clic sur un coffre `.rsvc`.
        for args in self.args_rx.try_iter().collect::<Vec<_>>() {
            if let Some(p) = crate::parse_vault_arg(&args).filter(|p| p.is_file()) {
                crate::ui::vault_panel::open_vault_file(&mut self.state, p);
                self.current_tab = Tab::Vault;
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                continue;
            }
            let files = crate::parse_sign_args(&args);
            if !files.is_empty() {
                for f in files {
                    if !self.state.sign_files.contains(&f) {
                        self.state.sign_files.push(f);
                    }
                }
                self.state.quick_sign_mode = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
        }
    }

    /// Lance la vérification en tâche de fond : automatique (au plus une fois par 24 h) ou manuelle
    /// (ignore ce délai). Sans effet si une vérification est déjà en cours.
    fn start_update_check(&mut self, manual: bool) {
        if self.update_rx.is_some() {
            return;
        }
        self.manual_check = manual;
        let (dir, ua) = (self.state.workdir.clone(), user_agent());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let id = crate::workdir::APP_ID;
            let status = if manual {
                update::check_now(&dir, id, id, VERSION, &ua)
            } else {
                update::check_throttled(&dir, id, id, VERSION, &ua)
            };
            let _ = tx.send(status);
        });
        self.update_rx = Some(rx);
    }

    fn start_install(&mut self) {
        let Some(release) = self.update.clone() else { return };
        let (dir, ua) = (self.state.workdir.clone(), user_agent());
        let checksum_text = self.state.lang.core().t("kit.update_checksum");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = update::install(&release, VERSION, &dir, &ua).map_err(|e| match e {
                update::UpdateError::Checksum => checksum_text,
                other => other.to_string(),
            });
            let _ = tx.send(r);
        });
        self.install_rx = Some(rx);
    }

    /// Messages d'état des panneaux → notifications de la charte (et journal).
    fn flush_status(&mut self) {
        if let Some((msg, color)) = self.state.status_msg.take() {
            let tone = if color == theme::GREEN { Tone::Success } else if color == theme::YELLOW { Tone::Warning } else if color == theme::RED || color == theme::RED_DANGER { Tone::Error } else { Tone::Info };
            log::info!("{msg}");
            self.toasts.push(tone, msg, "");
            self.state.status_timer = 0.0;
        }
    }

    /// Bandeau de progression des tâches de fond (génération de certificat, signature).
    fn background_progress(&mut self, ui: &mut egui::Ui) {
        use std::sync::atomic::Ordering;
        let now = ui.input(|i| i.time);
        if let Some(bg) = &self.state.bg_cert_gen {
            ui::progress_bar(ui, "bg_cert", 0.0, &bg.label, "", &[]);
        } else if let Some(bg) = &self.state.bg_sign {
            let current = bg.progress.load(Ordering::Relaxed);
            let frac = if bg.total > 0 { current as f32 / bg.total as f32 } else { 0.0 };
            ui::progress_bar(ui, "bg_sign", frac, self.state.lang.get("sign.signing_progress"), &format!("{current}/{}", bg.total), &[]);
        } else if self.task_logo.showing(now) {
            // Tâche terminée : le point vert / rouge reste visible 1 s avant de disparaître.
            rusty_ui::rusty_logo::ui::logo(ui, &mut self.task_logo, 16.0);
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
        }
    }

    fn status_info<'a>(&'a self, languages: &'a str, update_version: Option<&'a str>) -> ui::StatusInfo<'a> {
        ui::StatusInfo { online: self.online, languages, update: update_version, version: VERSION }
    }
}

impl eframe::App for RustySealApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|i| i.time);
        self.zones.begin_frame(ctx);
        self.poll_background(ctx);

        // ── Tâches de fond ─────────────────────────────────────────────────
        if let Some(bg) = &self.state.bg_cert_gen {
            if let Ok(result) = bg.rx.try_recv() {
                let context = bg.context;
                self.state.bg_cert_gen = None;
                self.state.bg_cert_result = Some((context, result));
            }
        }
        if let Some(bg) = &self.state.bg_sign {
            if let Ok(result) = bg.rx.try_recv() {
                let context = bg.context;
                for entry in result.audit_entries.iter().cloned() {
                    self.state.audit.append(entry).ok();
                }
                self.state.bg_sign = None;
                self.state.bg_sign_result = Some((context, crate::signing::SignJobResult {
                    ok_count: result.ok_count,
                    skipped: result.skipped,
                    errors: result.errors,
                    pairs: result.pairs,
                    audit_entries: vec![],
                }));
            }
        }
        // Vérifications de clés et liste du magasin Windows (fils séparés).
        if std::mem::take(&mut self.state.keys.dirty) {
            if let Err(e) = crate::keys::save(&self.state.workdir, &self.state.keys.profiles) {
                log::warn!("profils de clé : {e}");
            }
        }
        if self.state.keys.poll() {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        crate::ui::key_panel::form_window(ctx, &mut self.state);
        let has_bg_task = self.state.bg_cert_gen.is_some() || self.state.bg_sign.is_some();
        // Le point du logo suit les tâches de fond (charte, 04).
        if has_bg_task && !self.had_bg_task {
            self.logo.start(now);
            self.task_logo.start(now);
        } else if !has_bg_task && self.had_bg_task {
            let sign_ok = self.state.bg_sign_result.as_ref().map(|(_, r)| r.errors.is_empty()).unwrap_or(true);
            let cert_ok = self.state.bg_cert_result.as_ref().map(|(_, r)| r.is_ok()).unwrap_or(true);
            let ok = sign_ok && cert_ok;
            self.logo.finish(ok, now);
            self.task_logo.finish(ok, now);
        }
        self.had_bg_task = has_bg_task;
        if has_bg_task {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
        // Pas de fermeture pendant une tâche de fond.
        if has_bg_task && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.state.status_msg = Some((self.state.lang.get("common.task_running").to_string(), theme::YELLOW));
        }
        if self.state.close_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        self.state.vault.tick_auto_lock();

        let core = self.state.lang.core().clone();
        let languages = core.tf("kit.languages_count", &[("count", &rusty_core::lang::STEMS.len().to_string())]);
        let update_version = self.update.as_ref().map(|r| r.version.clone());
        let info = ui::AppInfo { name: "Rusty Seal".into(), description: self.state.lang.get("app.description").to_string(), version: VERSION.into() };
        let mut action = ui::status_bar(ctx, &self.status_info(&languages, update_version.as_deref()));

        if self.state.quick_sign_mode {
            // Signature rapide (clic droit ou --sign) : page « une tâche ».
            let a = ui::app_header(ctx, &mut self.logo, &info, &core.code());
            if a != ChromeAction::None {
                action = a;
            }
            ui::content(ctx, true, |ui| {
                self.background_progress(ui);
                crate::ui::quick_sign_panel::show(ui, &mut self.state);
            });
        } else {
            if let Some(tab) = self.state.pending_tab_switch.take() {
                self.current_tab = tab;
            }
            let labels: Vec<String> = SECTIONS.iter().map(|t| self.state.lang.get(section_key(*t)).to_string()).collect();
            let items: Vec<ui::SidebarItem> = SECTIONS.iter().zip(&labels).map(|(t, l)| ui::SidebarItem { icon: section_icon(*t), label: l }).collect();
            // Paramètres n'est pas dans le menu : aucun élément actif dans ce cas.
            let mut selected = SECTIONS.iter().position(|t| *t == self.current_tab).unwrap_or(usize::MAX);
            let before = (selected, self.settings.common.sidebar_collapsed);
            let a = ui::sidebar(ctx, &mut self.logo, &info, &items, &mut selected, &mut self.settings.common.sidebar_collapsed);
            if a != ChromeAction::None {
                action = a;
            }
            if selected != before.0 && selected < SECTIONS.len() {
                self.current_tab = SECTIONS[selected];
            }
            if self.settings.common.sidebar_collapsed != before.1 {
                self.save_settings();
            }
            let title = self.state.lang.get(section_key(self.current_tab)).to_string();
            let a = ui::toolbar(ctx, &title, |_| {});
            if a != ChromeAction::None {
                action = a;
            }
            ui::content(ctx, false, |ui| {
                self.background_progress(ui);
                match self.current_tab {
                    Tab::Vault => crate::ui::vault_panel::show(ui, &mut self.state),
                    Tab::Certificates => crate::ui::cert_panel::show(ui, &mut self.state),
                    Tab::Profiles => crate::ui::profile_panel::show(ui, &mut self.state),
                    Tab::Sign => crate::ui::sign_panel::show(ui, &mut self.state),
                    Tab::Verify => crate::ui::verify_panel::show(ui, &mut self.state),
                    Tab::Viewer => crate::ui::viewer_panel::show(ui, &mut self.state),
                    Tab::Audit => crate::ui::audit_panel::show(ui, &mut self.state),
                }
            });
        }
        match action {
            ChromeAction::Settings => {
                self.show_settings = true;
                self.state.quick_sign_mode = false;
            }
            ChromeAction::Language => self.show_language = true,
            ChromeAction::About => self.show_about = true,
            ChromeAction::Update => self.show_update = true,
            ChromeAction::None => {}
        }

        // Fenêtres communes.
        let tr = |k: &str| core.t(k);
        let langs: Vec<(String, String)> = rusty_core::lang::STEMS.iter().map(|s| (s.to_string(), rusty_core::lang::language_name(crate::i18n::PACKS, s))).collect();
        let folder = self.state.workdir.join("lang").display().to_string();
        if let Some(stem) = ui::language_window(ctx, &mut self.show_language, &tr, &core.stem, &langs, &folder) {
            self.set_language(ctx, stem);
        }
        let mut save_requested = false;
        let mut check_requested = false;
        let settings_title = self.state.lang.get("settings.title").to_string();
        ui::dialog(ctx, "settings", ui::icons::GEAR, &settings_title, &mut self.show_settings,
            |ui| {
                // Réglage commun du kit : vérification des mises à jour au démarrage.
                let (label, help, on, off) = (core.t("kit.check_updates"), core.t("kit.check_updates_help"), core.t("kit.update_on"), core.t("kit.update_off"));
                if rusty_ui::update_toggle_row(ui, &mut self.settings.common.check_updates, &label, &help, &on, &off) {
                    save_requested = true;
                }
                // Vérification manuelle : ignore le délai de 24 h.
                let checking = self.update_rx.is_some();
                if ui.add_enabled(!checking, egui::Button::new(core.t("kit.update_check_now"))).clicked() {
                    check_requested = true;
                }
                ui.add_space(8.0);
                crate::ui::settings_panel::show(ui, &mut self.state)
            }, |_| {});
        if save_requested {
            self.save_settings();
        }
        if check_requested {
            self.start_update_check(true);
        }
        ui::about_window(ctx, &mut self.show_about, &tr, &info, LICENSE, REPOSITORY, "rusty-suite");
        if let Some(v) = update_version {
            let installing = self.install_rx.is_some();
            if ui::update_window(ctx, &mut self.show_update, &tr, &v, installing) == ui::UpdateChoice::Install && !installing {
                self.start_install();
            }
        }

        self.flush_status();
        self.toasts.show(ctx);
        self.zones.end_frame(ctx);
        // Verrouillage automatique du coffre et notifications : rafraîchir chaque seconde.
        ctx.request_repaint_after(std::time::Duration::from_secs(1));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        update::mark_healthy(&self.state.workdir);
    }
}
