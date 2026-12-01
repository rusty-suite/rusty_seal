//! Clés de signature externes (voir `keys`) : liste et fenêtre d'ajout dans l'onglet
//! Profils, bloc « Signer avec une clé » dans la signature rapide et l'onglet Signer.
//!
//! Aucune de ces vues ne demande de déverrouiller le coffre : un profil de clé ne
//! contient pas de secret. Les appels à Windows (liste du magasin, vérification) durent
//! environ une seconde : ils tournent dans un fil séparé.

use crate::app::{AppState, BgSignContext};
use crate::keys::{self, Availability, KeyProfile, KeySource, StoreCert};
use crate::ui::theme;
use egui::{RichText, Ui};
use std::collections::HashMap;
use std::sync::mpsc::{channel, Receiver};

/// Formulaire d'ajout / modification.
#[derive(Default)]
pub struct KeyForm {
    /// Profil modifié (None = nouveau).
    editing: Option<String>,
    name: String,
    /// true = magasin Windows / jeton ; false = fichier PFX.
    use_store: bool,
    thumbprint: String,
    subject: String,
    pfx_path: String,
    timestamp_url: String,
    /// Mot de passe saisi pour « Tester » un PFX (jamais enregistré).
    test_password: zeroize::Zeroizing<String>,
    error: Option<String>,
}

/// État des clés dans l'application.
#[derive(Default)]
pub struct KeyUi {
    pub profiles: Vec<KeyProfile>,
    /// Profil choisi pour signer.
    pub selected: Option<String>,
    /// Mot de passe du PFX pour la signature en cours (effacé de la mémoire après usage).
    pub password: zeroize::Zeroizing<String>,
    /// Dernière vérification de chaque profil.
    status: HashMap<String, Availability>,
    checking: Option<(String, Receiver<Availability>)>,
    form: Option<KeyForm>,
    store: Vec<StoreCert>,
    store_error: Option<String>,
    store_rx: Option<Receiver<Result<Vec<StoreCert>, String>>>,
    /// Nouvelle vérification automatique de ce profil jusqu'à l'instant donné (logiciel de
    /// la clé ouvert : la carte ou SimplySign se déverrouille pendant ce temps).
    recheck: Option<(String, std::time::Instant)>,
    last_recheck: Option<std::time::Instant>,
    /// Profils pour lesquels le logiciel de la clé a déjà été ouvert automatiquement
    /// (une seule fois par session : ensuite, bouton).
    auto_opened: std::collections::HashSet<String>,
    /// Profils modifiés par une vérification (sujet relu dans Windows) : à enregistrer.
    pub dirty: bool,
}

impl KeyUi {
    pub fn load(workdir: &std::path::Path) -> Self {
        let profiles = keys::load(workdir);
        let selected = profiles.first().map(|p| p.id.clone());
        Self { profiles, selected, ..Default::default() }
    }

    fn selected_profile(&self) -> Option<&KeyProfile> {
        self.selected.as_ref().and_then(|id| self.profiles.iter().find(|p| &p.id == id))
    }

    /// Lance la vérification d'un profil (résultat lu par `poll`).
    fn start_check(&mut self, profile: &KeyProfile, password: &str) {
        self.status.remove(&profile.id);
        if profile.needs_password() && password.is_empty() {
            // Rien à demander à Windows : l'état affiché est la présence du fichier.
            return;
        }
        let (tx, rx) = channel();
        let (p, pw) = (profile.clone(), password.to_string());
        std::thread::spawn(move || {
            let _ = tx.send(keys::check(&p, &pw));
        });
        self.status.remove(&profile.id);
        self.checking = Some((profile.id.clone(), rx));
    }

    fn start_store_list(&mut self) {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(keys::list_store());
        });
        self.store_rx = Some(rx);
    }

    /// Résultats des tâches de fond ; true s'il faut redessiner.
    pub fn poll(&mut self) -> bool {
        let mut busy = false;
        // Vérifications répétées après l'ouverture du logiciel de la clé.
        if let Some((id, until)) = self.recheck.clone() {
            let now = std::time::Instant::now();
            let ready = matches!(self.status.get(&id), Some(Availability::Ready { .. }));
            if ready || now > until {
                self.recheck = None;
            } else {
                busy = true;
                let due = self.last_recheck.is_none_or(|t| now.duration_since(t).as_secs() >= 3);
                if due && self.checking.is_none() {
                    if let Some(p) = self.profiles.iter().find(|p| p.id == id).cloned() {
                        self.last_recheck = Some(now);
                        self.start_check(&p, "");
                    }
                }
            }
        }
        if let Some((id, rx)) = &self.checking {
            match rx.try_recv() {
                Ok(a) => {
                    // Certificat introuvable, expiré ou bientôt expiré : la liste du magasin
                    // sert à proposer le certificat renouvelé (voir `keys::renewal_for`).
                    let look_for_renewal = match &a {
                        Availability::Unavailable { reason, .. } => matches!(reason, keys::Reason::NotFound | keys::Reason::Expired | keys::Reason::NoKey),
                        Availability::Ready { not_after, .. } => expires_soon(not_after),
                    };
                    // Sujet enregistré abîmé par une ancienne version (accents « B□nziger ») :
                    // remplacé par celui que Windows vient de relire.
                    if let Availability::Ready { subject, .. } = &a {
                        if let Some(p) = self.profiles.iter_mut().find(|p| &p.id == id) {
                            if !subject.is_empty() && &p.subject != subject {
                                p.subject = subject.clone();
                                self.dirty = true;
                            }
                        }
                    }
                    self.status.insert(id.clone(), a);
                    self.checking = None;
                    if look_for_renewal && self.store_rx.is_none() {
                        self.start_store_list();
                    }
                }
                Err(_) => busy = true,
            }
        }
        if let Some(rx) = &self.store_rx {
            match rx.try_recv() {
                Ok(Ok(list)) => {
                    self.store = list;
                    self.store_error = None;
                    self.store_rx = None;
                }
                Ok(Err(e)) => {
                    self.store_error = Some(e);
                    self.store_rx = None;
                }
                Err(_) => busy = true,
            }
        }
        busy
    }
}

/// Date du jour (ISO) pour comparer aux dates de fin des certificats.
fn today() -> chrono::NaiveDate {
    chrono::Local::now().date_naive()
}

fn expires_soon(not_after: &str) -> bool {
    keys::days_left(not_after, today()).is_some_and(|d| d <= keys::EXPIRY_WARNING_DAYS)
}

/// Certificat renouvelé disponible pour ce profil (liste du magasin déjà lue).
fn renewal(state: &AppState, profile: &KeyProfile) -> Option<StoreCert> {
    let today = today().format("%Y-%m-%d").to_string();
    keys::renewal_for(profile, &state.keys.store, &today).cloned()
}

/// Conserve dans le coffre (déverrouillé) la clé publique d'une clé de signature externe :
/// certificat lié au profil (origine « Clé » ou « PFX »). Déjà présent (même empreinte) :
/// simplement relié au profil. Renvoie le nom du certificat dans le coffre.
fn keep_public_in_vault(state: &mut AppState, profile: &KeyProfile, cert_der: &[u8]) -> crate::error::Result<String> {
    let mut entry = crate::cert::import_der(profile.name.clone(), cert_der, None)?;
    let fingerprint = entry.fingerprint.clone();
    let existing = state.vault.certificates()?.into_iter().find(|c| c.fingerprint == fingerprint).map(|c| (c.alias.clone(), c.key_profile.clone()));
    if let Some((alias, linked)) = existing {
        if linked.as_deref() != Some(profile.id.as_str()) {
            if let Some(c) = state.vault.data_mut()?.certificates.get_mut(&alias) {
                c.key_profile = Some(profile.id.clone());
            }
            state.vault.save()?;
        }
        return Ok(alias);
    }
    entry.origin = if profile.needs_password() { crate::vault::types::CertOrigin::Pfx } else { crate::vault::types::CertOrigin::Hardware };
    entry.key_profile = Some(profile.id.clone());
    let alias = state.vault.add_certificate_unique(entry)?;
    log::info!("Clé publique de « {} » conservée dans le coffre", profile.name);
    Ok(alias)
}

/// Nom, dans le coffre, du certificat lié à ce profil de clé.
fn vault_alias_of(state: &AppState, profile: &KeyProfile) -> Option<String> {
    state.vault.certificates().ok()?.into_iter().find(|c| c.key_profile.as_deref() == Some(profile.id.as_str())).map(|c| c.alias.clone())
}

fn save(state: &mut AppState) {
    if let Err(e) = keys::save(&state.workdir, &state.keys.profiles) {
        state.status_msg = Some((e.to_string(), theme::RED));
    }
}

/// Texte d'une cause d'indisponibilité, détail technique entre parenthèses.
pub fn reason_text(lang: &crate::i18n::Lang, reason: keys::Reason, detail: &str) -> String {
    let base = lang.get(reason.key()).to_string();
    if detail.trim().is_empty() {
        base
    } else {
        format!("{base} ({})", detail.trim())
    }
}

/// Ligne d'état d'un profil (disponible, indisponible, en cours, non vérifié).
fn status_line(ui: &mut Ui, state: &AppState, profile: &KeyProfile) {
    let lang = &state.lang;
    if state.keys.checking.as_ref().is_some_and(|(id, _)| id == &profile.id) {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(RichText::new(lang.get("keys.checking")).small().weak());
        });
        return;
    }
    match state.keys.status.get(&profile.id) {
        Some(Availability::Ready { subject, not_after, .. }) => {
            let until = not_after.get(..10).unwrap_or(not_after);
            let name = keys::common_name(subject);
            ui.label(RichText::new(lang.fmt("keys.ready", &[("subject", &name), ("date", until)])).small().color(theme::GREEN)).on_hover_text(subject);
            if expires_soon(not_after) {
                ui.label(RichText::new(lang.fmt("keys.expires_soon", &[("date", until)])).small().color(theme::YELLOW));
            }
        }
        Some(Availability::Unavailable { reason, detail }) => {
            ui.label(RichText::new(reason_text(lang, *reason, detail)).small().color(theme::RED));
        }
        // PFX sans mot de passe saisi : seule la présence du fichier est vérifiable.
        None => match &profile.source {
            KeySource::PfxFile { path } if path.is_file() => {
                ui.label(RichText::new(lang.get("keys.pfx_found")).small().color(theme::GREEN));
            }
            KeySource::PfxFile { .. } => {
                ui.label(RichText::new(lang.get(keys::Reason::NoFile.key())).small().color(theme::RED));
            }
            KeySource::WindowsStore { .. } => {
                ui.label(RichText::new(lang.get("keys.not_checked")).small().weak());
            }
        },
    }
}

/// Ouvre le logiciel de la clé, puis revérifie la clé toutes les 3 s pendant une minute.
fn open_software(state: &mut AppState, profile: &KeyProfile, name: &str, exe: &std::path::Path) {
    match crate::proc::command(exe).spawn() {
        Ok(_) => {
            log::info!("{name} ouvert pour déverrouiller la clé « {} »", profile.name);
            state.keys.recheck = Some((profile.id.clone(), std::time::Instant::now() + std::time::Duration::from_secs(60)));
            state.keys.last_recheck = Some(std::time::Instant::now());
        }
        Err(e) => state.status_msg = Some((format!("{name} : {e}"), theme::RED)),
    }
}

/// Clé introuvable ou verrouillée : le logiciel de la clé (CardManager, SimplySign…) est
/// ouvert automatiquement une fois (Certum en premier), puis reste proposé en bouton ;
/// la clé est revérifiée pendant une minute.
fn unlock_helpers(ui: &mut Ui, state: &mut AppState, profile: &KeyProfile) {
    let locked = matches!(state.keys.status.get(&profile.id), Some(Availability::Unavailable { reason: keys::Reason::NotFound | keys::Reason::NoKey, .. }));
    if !locked {
        return;
    }
    let lang = state.lang.clone();
    let software = keys::key_software();
    if !state.keys.auto_opened.contains(&profile.id) && state.bg_sign.is_none() {
        state.keys.auto_opened.insert(profile.id.clone());
        if let Some((name, exe)) = software.first() {
            open_software(state, profile, name, exe);
            state.status_msg = Some((lang.fmt("keys.auto_opened", &[("name", name)]), theme::YELLOW));
        }
    }
    ui.horizontal_wrapped(|ui| {
        for (name, exe) in &software {
            if ui.small_button(lang.fmt("keys.open_software", &[("name", name)])).on_hover_text(lang.get("keys.open_software_help")).clicked() {
                open_software(state, profile, name, exe);
            }
        }
        if state.keys.recheck.as_ref().is_some_and(|(id, _)| id == &profile.id) {
            ui.spinner();
            ui.label(RichText::new(lang.get("keys.waiting_unlock")).small().weak());
        }
    });
}

fn source_text(lang: &crate::i18n::Lang, p: &KeyProfile) -> String {
    match &p.source {
        KeySource::WindowsStore { .. } => format!("{} · {}", lang.get("keys.source_store"), keys::common_name(&p.subject)),
        KeySource::PfxFile { path } => format!("{} · {}", lang.get("keys.source_pfx"), path.display()),
    }
}

// ─── Onglet Profils : gestion ─────────────────────────────────────────────────

pub fn manage(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();
    ui.group(|ui| {
        ui.label(RichText::new(lang.get("keys.title")).strong());
        ui.label(RichText::new(lang.get("keys.intro")).small().weak());
        ui.add_space(6.0);
        if state.keys.profiles.is_empty() {
            ui.label(RichText::new(lang.get("keys.none")).small().weak());
        }
        let mut action: Option<(usize, &str)> = None;
        for (i, p) in state.keys.profiles.clone().iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(rusty_ui::icons::rich(rusty_ui::icons::phosphor::KEY, 16.0));
                ui.label(RichText::new(&p.name).strong());
                ui.add(egui::Label::new(RichText::new(source_text(&lang, p)).small().weak()).truncate());
            });
            ui.horizontal(|ui| {
                ui.add_space(22.0);
                status_line(ui, state, p);
            });
            ui.horizontal(|ui| {
                ui.add_space(22.0);
                unlock_helpers(ui, state, p);
            });
            // Clé publique gardée dans le coffre (une fois la clé vérifiée, coffre ouvert).
            let ready_der = match state.keys.status.get(&p.id) {
                Some(Availability::Ready { cert_der, .. }) => Some(cert_der.clone()),
                _ => None,
            };
            // Clé publique dans le coffre : seulement si on le demande (bouton).
            let mut keep = false;
            ui.horizontal_wrapped(|ui| {
                ui.add_space(22.0);
                match vault_alias_of(state, p) {
                    Some(alias) => {
                        ui.label(RichText::new(lang.fmt("keys.kept_in_vault", &[("alias", &alias)])).small().color(theme::GREEN));
                    }
                    None if ready_der.is_some() && !state.vault.is_locked() => {
                        keep = ui.small_button(lang.get("keys.btn_keep_public")).on_hover_text(lang.get("keys.keep_help")).clicked();
                    }
                    None if ready_der.is_some() => {
                        ui.label(RichText::new(lang.get("keys.keep_unlock")).small().weak());
                    }
                    None => {}
                }
            });
            if let (true, Some(der)) = (keep, ready_der) {
                match keep_public_in_vault(state, p, &der) {
                    Ok(alias) => state.status_msg = Some((lang.fmt("keys.kept_in_vault", &[("alias", &alias)]), theme::GREEN)),
                    Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
                }
            }
            // Certificat renouvelé sur la clé : remplacement en un clic.
            if let Some(new) = renewal(state, p) {
                ui.horizontal(|ui| {
                    ui.add_space(22.0);
                    let until = new.not_after.get(..10).unwrap_or(&new.not_after).to_string();
                    ui.label(RichText::new(lang.fmt("keys.renewal_found", &[("date", &until)])).small().color(theme::YELLOW));
                    if ui.small_button(lang.get("keys.btn_use_renewal")).clicked() {
                        action = Some((i, "renew"));
                    }
                });
            }
            ui.horizontal(|ui| {
                ui.add_space(22.0);
                if ui.small_button(lang.get("keys.btn_check")).clicked() {
                    action = Some((i, "check"));
                }
                if ui.small_button(lang.get("keys.btn_edit")).clicked() {
                    action = Some((i, "edit"));
                }
                // Changer de certificat : même fenêtre, la liste des certificats de
                // Windows (clés branchées comprises) s'y recharge.
                if matches!(p.source, KeySource::WindowsStore { .. })
                    && ui.small_button(lang.get("keys.btn_change_cert")).on_hover_text(lang.get("keys.change_cert_hint")).clicked()
                {
                    action = Some((i, "edit"));
                }
                if ui.small_button(RichText::new(lang.get("keys.btn_delete")).color(theme::RED)).clicked() {
                    action = Some((i, "delete"));
                }
            });
            ui.add_space(4.0);
        }
        if ui.button(rusty_ui::icons::with_text(rusty_ui::icons::phosphor::PLUS, lang.get("keys.btn_add"))).clicked() {
            open_form(state, None);
        }
        match action {
            Some((i, "check")) => {
                let p = state.keys.profiles[i].clone();
                // PFX : vérification sans mot de passe = fichier présent ; le mot de passe
                // est contrôlé dans la fenêtre de modification ou à la signature.
                let pw = state.keys.password.to_string();
                state.keys.start_check(&p, &pw);
            }
            Some((i, "edit")) => open_form(state, Some(i)),
            Some((i, "renew")) => {
                if let Some(new) = renewal(state, &state.keys.profiles[i].clone()) {
                    let p = &mut state.keys.profiles[i];
                    p.source = KeySource::WindowsStore { thumbprint: new.thumbprint.clone() };
                    p.subject = new.subject.clone();
                    let p = p.clone();
                    save(state);
                    state.keys.start_check(&p, "");
                }
            }
            Some((i, "delete")) => {
                let p = state.keys.profiles.remove(i);
                state.keys.status.remove(&p.id);
                if state.keys.selected.as_deref() == Some(&p.id) {
                    state.keys.selected = state.keys.profiles.first().map(|p| p.id.clone());
                }
                save(state);
            }
            _ => {}
        }
    });
}

fn open_form(state: &mut AppState, index: Option<usize>) {
    let mut form = KeyForm { use_store: cfg!(windows), timestamp_url: keys::DEFAULT_TIMESTAMP.into(), ..Default::default() };
    if let Some(p) = index.and_then(|i| state.keys.profiles.get(i)) {
        form.editing = Some(p.id.clone());
        form.name = p.name.clone();
        form.subject = p.subject.clone();
        form.timestamp_url = p.timestamp_url.clone();
        match &p.source {
            KeySource::WindowsStore { thumbprint } => {
                form.use_store = true;
                form.thumbprint = thumbprint.clone();
            }
            KeySource::PfxFile { path } => {
                form.use_store = false;
                form.pfx_path = path.display().to_string();
            }
        }
    }
    state.keys.form = Some(form);
    state.keys.start_store_list();
}

/// Fenêtre d'ajout / modification d'un profil de clé.
pub fn form_window(ctx: &egui::Context, state: &mut AppState) {
    let Some(mut form) = state.keys.form.take() else { return };
    let lang = state.lang.clone();
    let mut open = true;
    let (mut save_it, mut cancel, mut refresh, mut test) = (false, false, false, false);
    let title = lang.get(if form.editing.is_some() { "keys.edit_title" } else { "keys.add_title" }).to_string();
    let store = state.keys.store.clone();
    let listing = state.keys.store_rx.is_some();
    let store_error = state.keys.store_error.clone();
    let test_profile = form_profile(&form);
    rusty_ui::dialog(
        ctx,
        "key_form",
        rusty_ui::icons::phosphor::KEY,
        &title,
        &mut open,
        |ui| {
            egui::Grid::new("key_form_grid").num_columns(2).spacing([8.0, 8.0]).show(ui, |ui| {
                ui.label(lang.get("keys.name"));
                ui.add(egui::TextEdit::singleline(&mut form.name).desired_width(320.0).hint_text(lang.get("keys.name_hint")));
                ui.end_row();
                ui.label(lang.get("keys.source"));
                ui.vertical(|ui| {
                    ui.add_enabled_ui(cfg!(windows), |ui| {
                        ui.radio_value(&mut form.use_store, true, lang.get("keys.source_store_long"));
                    });
                    ui.radio_value(&mut form.use_store, false, lang.get("keys.source_pfx_long"));
                });
                ui.end_row();
                if form.use_store {
                    ui.label(lang.get("keys.certificate"));
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            let current = if form.subject.is_empty() { lang.get("keys.choose_cert").to_string() } else { keys::common_name(&form.subject) };
                            // Certificats Certum (carte, SimplySign) en tête de liste.
                            let mut sorted: Vec<&keys::StoreCert> = store.iter().collect();
                            sorted.sort_by_key(|c| !keys::is_certum(&c.issuer));
                            egui::ComboBox::from_id_salt("key_store_combo").selected_text(current).width(320.0).height(420.0).show_ui(ui, |ui| {
                                ui.set_max_width(480.0);
                                for c in sorted {
                                    // Nom en gras ; en dessous : émetteur, fin de validité, type de
                                    // clé et marques. Le nom complet reste en info-bulle.
                                    let until = c.not_after.get(..10).unwrap_or(&c.not_after);
                                    let issuer = if c.issuer == c.subject { lang.get("keys.self_signed").to_string() } else { keys::common_name(&c.issuer) };
                                    let mut details = vec![issuer, lang.fmt("keys.valid_until", &[("date", until)])];
                                    if !c.algorithm.is_empty() {
                                        details.push(c.algorithm.clone());
                                    }
                                    if c.code_signing {
                                        details.push(lang.get("keys.code_signing").trim_matches(['[', ']']).to_string());
                                    }
                                    if keys::is_certum(&c.issuer) {
                                        details.push("Certum".into());
                                    }
                                    let mut job = egui::text::LayoutJob::default();
                                    let strong = egui::TextFormat { font_id: egui::FontId::proportional(14.0), color: ui.visuals().strong_text_color(), ..Default::default() };
                                    let weak = egui::TextFormat { font_id: egui::FontId::proportional(12.0), color: ui.visuals().weak_text_color(), ..Default::default() };
                                    job.append(&keys::common_name(&c.subject), 0.0, strong);
                                    job.append(&format!("\n{}", details.join("  ·  ")), 0.0, weak);
                                    job.wrap.max_width = 460.0;
                                    if ui.selectable_label(form.thumbprint == c.thumbprint, job).on_hover_text(format!("{}\n{}", c.subject, c.issuer)).clicked() {
                                        form.thumbprint = c.thumbprint.clone();
                                        form.subject = c.subject.clone();
                                        // Certum : son serveur d'horodatage, si l'actuel est celui par défaut.
                                        if keys::is_certum(&c.issuer) && (form.timestamp_url.trim().is_empty() || form.timestamp_url == keys::DEFAULT_TIMESTAMP) {
                                            form.timestamp_url = keys::CERTUM_TIMESTAMP.into();
                                        }
                                        if form.name.trim().is_empty() {
                                            form.name = c.subject.trim_start_matches("CN=").split(',').next().unwrap_or("").to_string();
                                        }
                                    }
                                }
                            });
                            if ui.small_button(rusty_ui::icons::rich(rusty_ui::icons::phosphor::ARROWS_CLOCKWISE, 14.0)).on_hover_text(lang.get("keys.refresh")).clicked() {
                                refresh = true;
                            }
                        });
                        if listing {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(RichText::new(lang.get("keys.listing")).small().weak());
                            });
                        } else if let Some(e) = &store_error {
                            ui.label(RichText::new(e).small().color(theme::RED));
                        } else if store.is_empty() {
                            ui.label(RichText::new(lang.get("keys.store_empty")).small().weak());
                        }
                        ui.label(RichText::new(lang.get("keys.store_help")).small().weak());
                        // Aide Certum : la carte ou SimplySign doivent être actifs pour que le
                        // certificat apparaisse dans Windows.
                        let certum = store.iter().filter(|c| keys::is_certum(&c.issuer)).count();
                        let text = if certum > 0 { lang.fmt("keys.certum_found", &[("n", &certum.to_string())]) } else { lang.get("keys.certum_help").to_string() };
                        ui.label(RichText::new(text).small().color(if certum > 0 { theme::GREEN } else { theme::GRAY }));
                    });
                    ui.end_row();
                } else {
                    ui.label(lang.get("keys.pfx_file"));
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut form.pfx_path).desired_width(280.0).hint_text("E:\\signature.pfx"));
                            if ui.small_button(rusty_ui::icons::rich(rusty_ui::icons::phosphor::FOLDER_OPEN, 14.0)).clicked() {
                                if let Some(f) = rfd::FileDialog::new().add_filter("PFX / P12", &["pfx", "p12"]).pick_file() {
                                    form.pfx_path = f.display().to_string();
                                    if form.name.trim().is_empty() {
                                        form.name = f.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                                    }
                                }
                            }
                        });
                        ui.label(RichText::new(lang.get("keys.pfx_help")).small().weak());
                    });
                    ui.end_row();
                    ui.label(lang.get("keys.password"));
                    let hint = lang.get("keys.password_test_hint").to_string();
                    crate::ui::password_input(ui, &mut form.test_password, 200.0, Some(&hint));
                    ui.end_row();
                }
                ui.label(lang.get("keys.timestamp"));
                ui.vertical(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut form.timestamp_url).desired_width(320.0));
                    ui.label(RichText::new(lang.get("keys.timestamp_help")).small().weak());
                });
                ui.end_row();
            });
            ui.add_space(6.0);
            if let Some(p) = &test_profile {
                ui.horizontal(|ui| {
                    if ui.button(lang.get("keys.btn_test")).clicked() {
                        test = true;
                    }
                    status_line(ui, state, p);
                });
            }
            if let Some(e) = &form.error {
                ui.label(RichText::new(e).color(theme::RED));
            }
        },
        |ui| {
            if ui.button(RichText::new(lang.get("keys.btn_save")).strong()).clicked() {
                save_it = true;
            }
            if ui.button(lang.get("common.cancel")).clicked() {
                cancel = true;
            }
        },
    );
    if refresh {
        state.keys.start_store_list();
    }
    if test {
        if let Some(p) = &test_profile {
            let pw = form.test_password.to_string();
            state.keys.start_check(p, &pw);
        }
    }
    if save_it {
        match form_profile(&form) {
            None => form.error = Some(lang.get("keys.incomplete").to_string()),
            Some(p) => {
                match state.keys.profiles.iter_mut().find(|e| Some(&e.id) == form.editing.as_ref()) {
                    // Modification : mêmes identifiant et métadonnées.
                    Some(existing) => {
                        existing.name = p.name;
                        existing.source = p.source;
                        existing.subject = p.subject;
                        existing.timestamp_url = p.timestamp_url;
                    }
                    None => {
                        state.keys.selected = Some(p.id.clone());
                        state.keys.profiles.push(p);
                    }
                }
                save(state);
                state.status_msg = Some((lang.get("keys.saved").to_string(), theme::GREEN));
                return;
            }
        }
    }
    if open && !cancel {
        state.keys.form = Some(form);
    }
}

/// Profil décrit par le formulaire, s'il est complet.
fn form_profile(form: &KeyForm) -> Option<KeyProfile> {
    let name = form.name.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let source = if form.use_store {
        (!form.thumbprint.is_empty()).then(|| KeySource::WindowsStore { thumbprint: form.thumbprint.clone() })?
    } else {
        let path = form.pfx_path.trim();
        (!path.is_empty()).then(|| KeySource::PfxFile { path: path.into() })?
    };
    let mut p = KeyProfile::new(name, source, if form.use_store { form.subject.clone() } else { String::new() });
    if let Some(id) = &form.editing {
        p.id = id.clone();
    }
    p.timestamp_url = form.timestamp_url.trim().to_string();
    Some(p)
}

// ─── Signature ────────────────────────────────────────────────────────────────

/// Bloc « Signer avec une clé » : choix du profil, état, mot de passe (PFX), bouton.
/// Renvoie true si une signature a été lancée.
pub fn sign_block(ui: &mut Ui, state: &mut AppState, context: BgSignContext) -> bool {
    let lang = state.lang.clone();
    if state.keys.profiles.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(lang.get("keys.none_short")).small().weak());
            if ui.small_button(lang.get("keys.btn_add")).clicked() {
                open_form(state, None);
            }
        });
        return false;
    }
    let mut started = false;
    ui.label(rusty_ui::Text::Overline.rich(lang.get("keys.sign_title")).color(rusty_ui::tokens::TEXT_SECONDARY));
    rusty_ui::card(ui, |ui| {
        let before = state.keys.selected.clone();
        // Choix de la clé : liste déroulante du kit.
        let names: Vec<String> = state.keys.profiles.iter().map(|p| p.name.clone()).collect();
        let mut idx = state.keys.selected.as_ref().and_then(|id| state.keys.profiles.iter().position(|p| &p.id == id)).unwrap_or(0);
        rusty_ui::setting_row(ui, lang.get("keys.profile"), None, |ui| {
            if rusty_ui::select(ui, ("key_sign_combo", context as u8), &mut idx, &names) {
                state.keys.selected = state.keys.profiles.get(idx).map(|p| p.id.clone());
            }
        });
        if state.keys.selected.is_none() {
            state.keys.selected = state.keys.profiles.first().map(|p| p.id.clone());
        }
        let Some(profile) = state.keys.selected_profile().cloned() else { return };
        // Vérification dès qu'un profil est choisi (jeton branché ? fichier présent ?).
        // Pas pendant une signature : le jeton est déjà sollicité.
        let first_look = !state.keys.status.contains_key(&profile.id) && state.keys.checking.is_none() && state.bg_sign.is_none();
        if !profile.needs_password() && (before != state.keys.selected || first_look) {
            state.keys.start_check(&profile, "");
        }
        ui.label(rusty_ui::Text::Caption.rich(source_text(&lang, &profile)).color(rusty_ui::tokens::TEXT_SECONDARY));
        status_line(ui, state, &profile);
        unlock_helpers(ui, state, &profile);
        if profile.needs_password() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(lang.get("keys.password")).small());
                crate::ui::password_input(ui, &mut state.keys.password, 200.0, None);
            });
        } else {
            ui.label(rusty_ui::Text::Caption.rich(lang.get("keys.pin_note")).color(rusty_ui::tokens::TEXT_MUTED));
        }
        ui.add_space(rusty_ui::tokens::SPACE_2);
        let running = state.bg_sign.is_some();
        if running && !profile.needs_password() {
            // Le PIN est demandé par Windows (fenêtre de la carte), pas par Rusty Seal.
            rusty_ui::banner(ui, rusty_ui::Tone::Info, lang.get("keys.pin_prompt"), Some(lang.get("keys.pin_prompt_help")));
        }
        let unavailable = matches!(state.keys.status.get(&profile.id), Some(Availability::Unavailable { .. })) && !profile.needs_password();
        let to_sign = state.files_to_sign(context).len();
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let can = !running && to_sign > 0 && !unavailable && (!profile.needs_password() || !state.keys.password.is_empty());
            if rusty_ui::button_enabled(ui, can, lang.get("keys.btn_sign"), rusty_ui::ButtonKind::Primary).clicked() {
                start_sign(state, &profile, context);
                started = true;
            }
            if unavailable && ui.small_button(lang.get("keys.btn_check")).clicked() {
                state.keys.start_check(&profile, "");
            }
        });
    });
    started
}

/// Lance la signature du lot avec le profil de clé, dans un fil séparé.
fn start_sign(state: &mut AppState, profile: &KeyProfile, context: BgSignContext) {
    let files = state.files_to_sign(context);
    let meta = if profile.metadata.author.is_empty() && profile.metadata.description.is_empty() { state.sign_meta.clone() } else { profile.metadata.clone() };
    let opts = keys::job::Options {
        out_dir: state.sign_output_dir.clone(),
        overwrite: state.sign_overwrite_sig,
        create_copy: state.sign_create_copy,
        copy_prefix: state.lang.get("sign.signed_copy_prefix").to_string(),
    };
    let password = std::mem::take(&mut state.keys.password);
    let lang = state.lang.clone();
    let profile = profile.clone();
    let total = files.len();
    let progress = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let progress_clone = progress.clone();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let text = |r: keys::Reason, d: &str| reason_text(&lang, r, d);
        let result = keys::job::run(&files, &profile, &password, meta, &opts, &progress_clone, &text);
        tx.send(result).ok();
    });
    state.quick_sign_errors.clear();
    // Prochaine vérification : l'état a pu changer (jeton retiré…).
    state.keys.status.remove(&state.keys.selected.clone().unwrap_or_default());
    state.bg_sign = Some(crate::app::BgSign { rx, progress, total, context });
}
