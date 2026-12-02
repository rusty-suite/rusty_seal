use egui::{RichText, Ui};
use crate::app::AppState;
use crate::ui::theme;
use crate::vault::types::SigningMetadata;

pub fn show(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();

    // Handle background sign result (QuickSign context only)
    if matches!(state.bg_sign_result.as_ref(), Some((crate::app::BgSignContext::QuickSign, _))) {
        let (_, result) = state.bg_sign_result.take().unwrap();
        if result.ok_count > 0 || result.skipped > 0 {
            state.quick_sign_done = Some((result.ok_count, result.skipped));
            state.quick_sign_signed_paths = result.pairs;
        }
        if !result.errors.is_empty() {
            state.quick_sign_errors = result.errors;
        }
    }

    // Handle background cert gen result (QuickSignInline context only)
    if matches!(state.bg_cert_result.as_ref(), Some((crate::app::BgCertContext::QuickSignInline, _))) {
        let (_, result) = state.bg_cert_result.take().unwrap();
        match result {
            Ok(entry) => {
                let alias = entry.alias.clone();
                match state.vault.add_certificate(entry) {
                    Ok(()) => {
                        let profile_id = state.sign_selected_profile.clone();
                        state.sign_cert_alias = alias.clone();
                        state.sign_profile_before_compat_change = None;
                        state.quick_sign_errors.clear();
                        state.quick_sign_show_create_cert = false;
                        state.new_cert = crate::app::NewCertForm::default();
                        state.status_msg = Some((lang.get("cert.created_ok").to_string(), theme::GREEN));
                        if let Some(pid) = profile_id {
                            state.quick_sign_offer_add_cert_to_profile = Some((alias, pid));
                        }
                    }
                    Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
                }
            }
            Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
        }
    }

    // Page type « Une tâche » (charte 01) : cartes des fichiers, réglages (clé), actions à
    // droite, bannière de résultat. Le nom du programme est dans l'en-tête.
    use rusty_ui::tokens as tk;

    // Signature terminée : lecture des fichiers signés (certificat relu dans chaque fichier).
    if let Some(r) = state.quick_sign_inspect_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
        state.quick_sign_inspect = r;
        state.quick_sign_inspect_rx = None;
    }

    if let Some((signed, skipped)) = state.quick_sign_done {
        show_done(ui, state, signed, skipped);
        return;
    }

    // Erreurs de la dernière signature (clé comme coffre) : toujours visibles.
    let lang = state.lang.clone();
    if !state.quick_sign_errors.is_empty() {
        let text = state.quick_sign_errors.join("\n");
        rusty_ui::banner(ui, rusty_ui::Tone::Error, lang.get("sign.errors_title"), Some(&text));
        ui.add_space(tk::SPACE_4);
    }

    // Étape 1 : les fichiers, et ce qu'ils portent déjà.
    read_existing(state);
    show_files(ui, state);
    ui.add_space(tk::SPACE_4);
    let reading = state.sign_existing_rx.is_some();
    let nothing_left = !reading && !state.sign_files.is_empty() && state.files_to_sign(crate::app::BgSignContext::QuickSign).is_empty();
    if nothing_left {
        rusty_ui::banner(ui, rusty_ui::Tone::Info, lang.get("sign.all_already_signed"), None);
        ui.add_space(tk::SPACE_4);
    }

    // Étape 2 : la clé de signature (carte, jeton, PFX), sans coffre.
    if crate::ui::key_panel::sign_block(ui, state, crate::app::BgSignContext::QuickSign) {
        return;
    }

    // Étape 3 (au besoin) : un certificat du coffre. Avec une clé de signature configurée,
    // le coffre reste replié : on ne demande son mot de passe que si on le choisit.
    if state.keys.profiles.is_empty() {
        vault_step(ui, state);
    } else {
        ui.add_space(tk::SPACE_4);
        egui::CollapsingHeader::new(rusty_ui::Text::Label.rich(lang.get("keys.or_vault")).color(tk::TEXT_SECONDARY))
            .id_salt("qs_vault")
            .default_open(false)
            .show(ui, |ui| vault_step(ui, state));
    }
}

fn vault_step(ui: &mut Ui, state: &mut AppState) {
    if state.vault.is_locked() {
        show_unlock_step(ui, state);
    } else {
        show_profile_step(ui, state);
    }
}

/// Lit (en arrière-plan) les signatures déjà présentes dans les fichiers à signer ; relancé
/// quand la liste change (clic droit sur d'autres fichiers pendant que la fenêtre est ouverte).
fn read_existing(state: &mut AppState) {
    if let Some(found) = state.sign_existing_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
        state.sign_existing_rx = None;
        state.sign_already = found
            .into_iter()
            .filter_map(|(path, f)| {
                use crate::viewer::FileCerts;
                let who = match f {
                    // Fichier modifié depuis sa signature : à signer à nouveau.
                    FileCerts::Authenticode { status, .. } if status == "HashMismatch" => return None,
                    FileCerts::Authenticode { signer: Some(c), .. } => c.subject,
                    FileCerts::Sidecar { signer, verified: Ok(()), .. } => signer.map(|c| c.subject).unwrap_or_default(),
                    _ => return None,
                };
                Some((path, crate::keys::common_name(&who)))
            })
            .collect();
    }
    if state.sign_existing_rx.is_none() && state.sign_existing_for != state.sign_files {
        let files = state.sign_files.clone();
        state.sign_existing_for = files.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::viewer::inspect(&files));
        });
        state.sign_existing_rx = Some(rx);
    }
}

/// État d'un fichier avant signature : déjà signé (et par qui), ou prêt.
fn file_state(ui: &mut Ui, state: &mut AppState, f: &std::path::Path) {
    use rusty_ui::{tokens as tk, ButtonKind, Text};
    let lang = state.lang.clone();
    if state.sign_existing_rx.is_some() {
        rusty_ui::working(ui, lang.get("sign.checking_existing"));
        return;
    }
    let Some((_, who)) = state.sign_already.iter().find(|(p, _)| p == f).cloned() else {
        ui.label(Text::Caption.rich(lang.get("sign.file_ready")).color(tk::TEXT_SECONDARY));
        return;
    };
    let resign = state.sign_resign.iter().any(|p| p == f);
    ui.horizontal_wrapped(|ui| {
        let text = if resign { lang.fmt("sign.will_resign", &[("who", &who)]) } else { lang.fmt("sign.already_signed", &[("who", &who)]) };
        ui.label(Text::Caption.rich(text).color(if resign { tk::WARNING } else { tk::SUCCESS }));
        let label = if resign { lang.get("sign.keep_existing") } else { lang.get("sign.resign_anyway") };
        if rusty_ui::button(ui, label, ButtonKind::Link).clicked() {
            if resign {
                state.sign_resign.retain(|p| p != f);
            } else {
                state.sign_resign.push(f.to_path_buf());
            }
        }
    });
}

/// Signature appliquée à un fichier (texte de la carte).
fn kind_text(lang: &crate::i18n::Lang, path: &std::path::Path) -> String {
    if crate::keys::is_authenticode_target(path) { lang.get("sign.kind_authenticode").to_string() } else { lang.get("sign.kind_sidecar").to_string() }
}

/// Une carte par fichier (fiche FileCard) ; au-delà de quelques fichiers, une liste compacte.
fn show_files(ui: &mut Ui, state: &mut AppState) {
    use rusty_ui::{tokens as tk, Text};
    let lang = state.lang.clone();
    let mut remove = None;
    if state.sign_files.len() <= 3 {
        for (i, f) in state.sign_files.clone().iter().enumerate() {
            let name = f.file_name().unwrap_or_default().to_string_lossy().to_string();
            let dir = f.parent().map(|p| p.display().to_string()).unwrap_or_default();
            let size = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
            let meta = format!("{} · {}", human_size(size), kind_text(&lang, f));
            let path = f.clone();
            if rusty_ui::file_card(ui, &name, &meta, &dir, |ui| file_state(ui, state, &path)) {
                remove = Some(i);
            }
            ui.add_space(tk::SPACE_2);
        }
    } else {
        ui.label(Text::Overline.rich(format!("{}  ({})", lang.get("sign.files"), state.sign_files.len())).color(tk::TEXT_SECONDARY));
        rusty_ui::card(ui, |ui| {
            // Toutes les lignes, sans petite zone qui défile : la page défile.
            {
                for (i, f) in state.sign_files.iter().enumerate() {
                    let name = f.file_name().unwrap_or_default().to_string_lossy().to_string();
                    ui.horizontal(|ui| {
                        ui.label(rusty_ui::icons::rich(rusty_ui::icons::FILE, 16.0).color(tk::TEXT_SECONDARY));
                        ui.label(Text::Body.rich(&name).color(tk::TEXT_PRIMARY)).on_hover_text(f.display().to_string());
                        match state.sign_already.iter().find(|(p, _)| p == f) {
                            Some((_, who)) if !state.sign_resign.contains(f) => {
                                ui.label(Text::Caption.rich(lang.fmt("sign.already_signed", &[("who", who)])).color(tk::SUCCESS));
                            }
                            _ => {
                                ui.label(Text::Caption.rich(kind_text(&lang, f)).color(tk::TEXT_MUTED));
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if rusty_ui::icon_button(ui, rusty_ui::icons::CLOSE, lang.get("sign.remove_file")).clicked() {
                                remove = Some(i);
                            }
                        });
                    });
                }
            }
        });
    }
    if let Some(i) = remove {
        state.sign_files.remove(i);
    }
    // Programmes et coffre seul : ils recevraient un .sig, pas une signature Windows.
    let pe_count = state.sign_files.iter().filter(|p| is_pe_file(p)).count();
    if pe_count > 0 && state.keys.profiles.is_empty() {
        rusty_ui::banner(ui, rusty_ui::Tone::Warning, lang.get("sign.compat_pe_warn"), None);
    }
}

fn human_size(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} Go", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} Mo", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.0} Ko", n as f64 / 1024.0),
        n => format!("{n} o"),
    }
}

fn is_pe_file(path: &std::path::Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
            .as_deref(),
        Some("exe" | "dll" | "sys" | "ocx" | "drv" | "efi" | "msi" | "msp" | "msu" | "scr")
    )
}

fn show_unlock_step(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();

    rusty_ui::card(ui, |ui| {
        let vault_name = state
            .vault_registry
            .get(state.active_vault_idx)
            .map(|r| r.name.as_str())
            .unwrap_or("Vault");

        ui.horizontal(|ui| {
            ui.label(RichText::new(lang.get("vault.title")).weak().small());
            ui.label(RichText::new(vault_name).strong().small());
            ui.label(
                RichText::new(format!("  {}", lang.get("vault.locked")))
                    .color(theme::YELLOW)
                    .small(),
            );
        });

        ui.add_space(10.0);

        ui.horizontal(|ui| {
            ui.label(RichText::new(lang.get("vault.password")).small());
            let hint = lang.get("vault.password").to_string();
            let resp = crate::ui::password_input(ui, &mut state.pw_input, 280.0, Some(&hint));
            // Allow Enter key to unlock
            let enter_pressed = resp.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter));

            let do_unlock = enter_pressed
                || ui
                    .add_enabled(
                        !state.pw_input.is_empty(),
                        egui::Button::new(
                            RichText::new(lang.get("vault.btn_unlock")).strong(),
                        ),
                    )
                    .clicked();

            if do_unlock && !state.pw_input.is_empty() {
                let pw = state.pw_input.clone();
                let keyfile_data = state.keyfile_path.as_ref().and_then(|p| std::fs::read(p).ok());
                match state.vault.unlock(&pw, keyfile_data.as_deref()) {
                    Ok(()) => {
                        state.pw_input.clear();
                        state.status_msg =
                            Some((lang.get("vault.unlocked_ok").to_string(), theme::GREEN));
                    }
                    Err(e) => {
                        state.status_msg = Some((e.localized(&state.lang), theme::RED));
                    }
                }
            }
        });
    });
}

fn show_profile_step(ui: &mut Ui, state: &mut AppState) {
    if state.quick_sign_show_create_cert {
        rusty_ui::card(ui, |ui| {
            show_inline_cert_create(ui, state);
        });
        return;
    }

    let lang = state.lang.clone();

    // Offer to add a newly-created cert to the active profile's compatible list
    if let Some((cert_alias, profile_id)) = state.quick_sign_offer_add_cert_to_profile.clone() {
        let profile_name = state.vault.profiles().unwrap_or_default()
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| p.name.clone());

        if let Some(pname) = profile_name {
            rusty_ui::card(ui, |ui| {
                egui::Frame::new()
                    .fill(rusty_ui::tokens::SUCCESS_BG)
                    .inner_margin(egui::Margin::same(8))
                    .corner_radius(rusty_ui::theme::radius(rusty_ui::tokens::RADIUS_LG))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("{}",
                                lang.get("sign.compat_add_to_profile")
                                    .replace("{cert}", &cert_alias)
                                    .replace("{profile}", &pname)
                            ))
                            .small()
                            .color(theme::GREEN_SOFT),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.button(RichText::new(lang.get("sign.compat_add_yes")).strong()).clicked() {
                                let pid = profile_id.clone();
                                let calias = cert_alias.clone();
                                // Clone the profile out before the mutable add_profile call
                                let existing: Option<crate::vault::types::Profile> = state.vault.profiles()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .find(|p| p.id == pid)
                                    .cloned();
                                if let Some(mut p) = existing {
                                    p.cert_aliases.push(calias);
                                    state.vault.add_profile(p).ok();
                                }
                                state.quick_sign_offer_add_cert_to_profile = None;
                            }
                            ui.add_space(6.0);
                            if ui.button(lang.get("sign.compat_add_later")).clicked() {
                                state.quick_sign_offer_add_cert_to_profile = None;
                            }
                        });
                    });
            });
            ui.add_space(6.0);
        } else {
            // Profile no longer exists
            state.quick_sign_offer_add_cert_to_profile = None;
        }
    }

    rusty_ui::card(ui, |ui| {
        ui.label(
            RichText::new(format!("{}", lang.get("vault.unlocked")))
                .color(theme::GREEN_SOFT)
                .small(),
        );
        ui.add_space(10.0);

        // Profile selector
        let profiles: Vec<_> = state
            .vault
            .profiles()
            .unwrap_or_default()
            .into_iter()
            .cloned()
            .collect();

        // Pre-compute per-profile compatibility badges (outside the ComboBox closure to avoid borrow conflicts)
        let has_ps1 = state.sign_files.iter().any(|p| crate::signing::authenticode::is_authenticode_target(p));
        let profile_labels: Vec<String> = profiles.iter().map(|p| {
            if !has_ps1 {
                return p.name.clone();
            }
            let primary_ok = state.vault.get_cert(&p.cert_alias).ok()
                .map(|c| c.algorithm != crate::vault::types::KeyAlgorithm::Ed25519)
                .unwrap_or(true);
            if primary_ok {
                format!("{}", p.name)
            } else {
                let has_compat_alt = p.cert_aliases.iter().any(|a| {
                    state.vault.get_cert(a).ok()
                        .map(|c| c.algorithm != crate::vault::types::KeyAlgorithm::Ed25519)
                        .unwrap_or(false)
                });
                if has_compat_alt {
                    format!("{}", p.name)
                } else {
                    format!("{}", p.name)
                }
            }
        }).collect();

        ui.horizontal(|ui| {
            ui.label(RichText::new(lang.get("sign.profile")).small());

            let selected_label = state
                .sign_selected_profile
                .as_deref()
                .and_then(|id| {
                    profiles.iter().position(|p| p.id == id)
                        .map(|i| profile_labels[i].as_str())
                })
                .unwrap_or_else(|| lang.get("sign.no_profile"));

            egui::ComboBox::from_id_salt("qs_profile_combo")
                .selected_text(selected_label)
                .width(280.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_value(
                            &mut state.sign_selected_profile,
                            None,
                            lang.get("sign.no_profile"),
                        )
                        .clicked()
                    {
                        state.sign_meta = SigningMetadata::default();
                        state.sign_cert_alias.clear();
                        state.sign_profile_before_compat_change = None;
                    }
                    for (p, label) in profiles.iter().zip(profile_labels.iter()) {
                        if ui
                            .selectable_value(
                                &mut state.sign_selected_profile,
                                Some(p.id.clone()),
                                label.as_str(),
                            )
                            .clicked()
                        {
                            state.sign_meta = p.default_metadata.clone();
                            state.sign_cert_alias = p.cert_alias.clone();
                            state.quick_sign_errors.clear();
                            state.sign_profile_before_compat_change = None;
                            let alt_aliases = p.cert_aliases.clone();
                            try_auto_switch_cert(state, &alt_aliases);
                        }
                    }
                });
        });

        // If no cert set via profile, show direct cert selector
        if state.sign_cert_alias.is_empty() {
            let certs: Vec<_> = state
                .vault
                .certificates()
                .unwrap_or_default()
                .iter()
                .map(|c| c.alias.clone())
                .collect();

            ui.horizontal(|ui| {
                ui.label(RichText::new(lang.get("sign.certificate")).small());
                egui::ComboBox::from_id_salt("qs_cert_combo")
                    .selected_text(lang.get("sign.choose_cert").to_string())
                    .width(280.0)
                    .show_ui(ui, |ui| {
                        for alias in &certs {
                            if ui.selectable_value(
                                &mut state.sign_cert_alias,
                                alias.clone(),
                                alias.as_str(),
                            ).clicked() {
                                state.quick_sign_errors.clear();
                            }
                        }
                    });
            });
        }

        // ── Compatibility check (shown immediately on selection) ─────────
        show_compat_block(ui, state, &lang, true);

        ui.add_space(8.0);

        // Copy mode toggle
        ui.horizontal(|ui| {
            ui.selectable_value(&mut state.sign_create_copy, false, lang.get("sign.output_mode_inplace"));
            ui.selectable_value(&mut state.sign_create_copy, true,
                format!("{} ({}…)", lang.get("sign.output_mode_copy"), lang.get("sign.signed_copy_prefix")));
        });

        ui.add_space(8.0);

        let can_sign =
            !state.files_to_sign(crate::app::BgSignContext::QuickSign).is_empty() && !state.sign_cert_alias.is_empty();

        let signing_in_progress = state.bg_sign.as_ref()
            .map(|b| b.context == crate::app::BgSignContext::QuickSign)
            .unwrap_or(false);

        if signing_in_progress {
            let bg = state.bg_sign.as_ref().unwrap();
            let current = bg.progress.load(std::sync::atomic::Ordering::Relaxed);
            let total = bg.total;
            let frac = if total > 0 { current as f32 / total as f32 } else { 0.0 };
            ui.add(egui::ProgressBar::new(frac).animate(true).desired_width(300.0)
                .text(format!("{} / {}", current, total)));
        } else {
            ui.horizontal(|ui| {
                if ui
                    .button(RichText::new(lang.get("common.no")).color(theme::GRAY))
                    .clicked()
                {
                    state.close_requested = true;
                }

                ui.add_space(20.0);

                if ui
                    .add_enabled(
                        can_sign,
                        egui::Button::new(
                            RichText::new(format!("{}", lang.get("sign.btn_sign")))
                                .strong()
                                .color(theme::GREEN_SOFT),
                        ),
                    )
                    .clicked()
                {
                    state.quick_sign_errors.clear();
                    crate::ui::sign_panel::start_sign_bg(state, crate::app::BgSignContext::QuickSign);
                }

                if !can_sign {
                    ui.label(
                        RichText::new(lang.get("sign.need_files_cert"))
                            .small()
                            .weak(),
                    );
                }
            });
        }

        // Persistent error display - stays visible until the user changes selection
        if !state.quick_sign_errors.is_empty() {
            ui.add_space(8.0);
            egui::Frame::new()
                .fill(rusty_ui::tokens::DANGER_BG)
                .inner_margin(egui::Margin::same(8))
                .corner_radius(rusty_ui::theme::radius(rusty_ui::tokens::RADIUS_LG))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(lang.get("sign.failed_title"))
                            .strong()
                            .color(theme::RED),
                    );
                    for err in &state.quick_sign_errors.clone() {
                        ui.label(RichText::new(format!("• {}", err)).small().color(theme::RED));
                    }
                });
        }
    });
}

/// Résultat (charte : bannière, puis une carte par fichier signé avec le certificat relu
/// dans le fichier, actions à droite).
fn show_done(ui: &mut Ui, state: &mut AppState, signed: usize, skipped: usize) {
    use rusty_ui::{tokens as tk, ButtonKind, Text};
    let lang = state.lang.clone();
    let mut title = lang.fmt("sign.done_title", &[("n", &signed.to_string())]);
    if skipped > 0 {
        title.push_str(&format!(" · {} {}", skipped, lang.get("sign.skipped")));
    }
    rusty_ui::banner(ui, rusty_ui::Tone::Success, &title, Some(lang.get("sign.done_checked")));
    if !state.quick_sign_errors.is_empty() {
        rusty_ui::banner(ui, rusty_ui::Tone::Error, lang.get("sign.errors_title"), Some(&state.quick_sign_errors.join("\n")));
    }
    ui.add_space(tk::SPACE_4);

    // Lecture des fichiers signés, une fois (fil séparé : Windows met une seconde).
    let pairs = state.quick_sign_signed_paths.clone();
    if state.quick_sign_inspect.is_empty() && state.quick_sign_inspect_rx.is_none() && !pairs.is_empty() {
        let files: Vec<std::path::PathBuf> = pairs.iter().map(|(target, _)| target.clone()).collect();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::viewer::inspect(&files));
        });
        state.quick_sign_inspect_rx = Some(rx);
    }
    // Actions juste sous la bannière : toujours visibles, même avec une longue liste.
    // Alignées à droite : secondaires puis principale (charte 01).
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        if rusty_ui::button(ui, lang.get("common.close"), ButtonKind::Primary).clicked() {
            state.close_requested = true;
        }
        if let Some(dir) = pairs.first().and_then(|(t, _)| t.parent()).map(|d| d.to_path_buf()) {
            if rusty_ui::button(ui, lang.get("common.open_folder"), ButtonKind::Secondary).clicked() {
                crate::app::open_in_file_manager(&dir);
            }
        }
        if rusty_ui::button(ui, lang.get("common.open_app"), ButtonKind::Secondary).clicked() {
            state.quick_sign_mode = false;
        }
    });
    ui.add_space(tk::SPACE_4);

    // Une carte par fichier signé, sur toute la hauteur de la page : la page défile
    // (zone de contenu du kit), pas une petite liste à part.
    {
        for (target, sig) in &pairs {
            let name = target.file_name().unwrap_or_default().to_string_lossy().to_string();
            let dir = target.parent().map(|p| p.display().to_string()).unwrap_or_default();
            let meta = if target == sig { lang.get("sign.done_authenticode").to_string() } else { format!("{} · {}", lang.get("sign.done_sidecar"), sig.file_name().unwrap_or_default().to_string_lossy()) };
            rusty_ui::file_card(ui, &name, &meta, &dir, |ui| {
                use crate::viewer::FileCerts;
                let id = format!("qs-{}", target.display());
                match state.quick_sign_inspect.iter().find(|(p, _)| p == target).map(|(_, r)| r) {
                    None => rusty_ui::working(ui, lang.get("viewer.reading")),
                    Some(FileCerts::Authenticode { signer: Some(c), timestamp, .. }) => {
                        crate::ui::viewer_panel::cert_rows(ui, &lang, c, &id);
                        if timestamp.is_none() {
                            ui.label(Text::Caption.rich(lang.get("viewer.no_timestamp")).color(tk::WARNING));
                        }
                    }
                    Some(FileCerts::Sidecar { signer: Some(c), .. }) => {
                        crate::ui::viewer_panel::cert_rows(ui, &lang, c, &id);
                    }
                    Some(FileCerts::Error(e)) => rusty_ui::banner(ui, rusty_ui::Tone::Error, lang.get("viewer.error"), Some(e)),
                    Some(_) => {
                        ui.label(Text::Caption.rich(lang.get("viewer.nothing")).color(tk::TEXT_MUTED));
                    }
                }
            });
            ui.add_space(tk::SPACE_2);
        }
    }
}

/// Detects cert/file incompatibility and shows an actionable warning block.
/// Also handles the "create similar profile" offer when a compatible cert is chosen.
/// `in_quick_sign`: if true, "create cert" button opens the main app on Certs tab.
pub fn show_compat_block(ui: &mut Ui, state: &mut AppState, lang: &crate::i18n::Lang, in_quick_sign: bool) {
    use crate::signing::authenticode::is_authenticode_target;
    use crate::vault::types::KeyAlgorithm;

    let has_ps1 = state.sign_files.iter().any(|p| is_authenticode_target(p));
    if !has_ps1 || state.sign_cert_alias.is_empty() {
        return;
    }

    let algo = state.vault.get_cert(&state.sign_cert_alias)
        .ok()
        .map(|c| c.algorithm.clone());

    let is_ed25519 = matches!(algo, Some(KeyAlgorithm::Ed25519));

    if is_ed25519 {
        // Remember which profile was active when incompatibility appeared
        if state.sign_profile_before_compat_change.is_none() {
            state.sign_profile_before_compat_change = Some(
                state.sign_selected_profile.clone().unwrap_or_else(|| "__none__".into())
            );
        }

        ui.add_space(6.0);
        egui::Frame::new()
            .fill(rusty_ui::tokens::WARNING_BG)
            .inner_margin(egui::Margin::same(8))
            .corner_radius(rusty_ui::theme::radius(rusty_ui::tokens::RADIUS_LG))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(format!("{}", lang.get("sign.compat_title")))
                        .strong()
                        .color(theme::YELLOW),
                );
                ui.label(
                    RichText::new(lang.get("sign.compat_ps1_ed25519_warn"))
                        .small()
                        .color(theme::YELLOW),
                );

                // Live list of compatible certs - updates as soon as a new cert is created
                let compat_certs: Vec<String> = state.vault.certificates()
                    .unwrap_or_default()
                    .iter()
                    .filter(|c| c.algorithm != KeyAlgorithm::Ed25519)
                    .map(|c| c.alias.clone())
                    .collect();
                if !compat_certs.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(lang.get("sign.compat_use_existing")).small().weak());
                    ui.horizontal_wrapped(|ui| {
                        for alias in &compat_certs {
                            if ui.button(RichText::new(alias).small()).clicked() {
                                state.sign_cert_alias = alias.clone();
                                state.sign_profile_before_compat_change = None;
                                state.quick_sign_errors.clear();
                                state.quick_sign_show_create_cert = false;
                            }
                        }
                    });
                }

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new(lang.get("sign.compat_action_create_cert")).strong()).clicked() {
                        if in_quick_sign {
                            state.new_cert = crate::app::NewCertForm {
                                alias: "RSA Code Signing".into(),
                                algorithm: crate::vault::types::KeyAlgorithm::Rsa2048,
                                common_name: "Code Signing".into(),
                                org: String::new(),
                                country: "US".into(),
                                email: String::new(),
                                ..crate::app::NewCertForm::default()
                            };
                            state.quick_sign_show_create_cert = true;
                        } else {
                            state.new_cert = crate::app::NewCertForm {
                                alias: "RSA Code Signing".into(),
                                algorithm: crate::vault::types::KeyAlgorithm::Rsa2048,
                                common_name: "Code Signing".into(),
                                org: String::new(),
                                country: "US".into(),
                                email: String::new(),
                                ..crate::app::NewCertForm::default()
                            };
                            state.pending_tab_switch = Some(crate::app::Tab::Certificates);
                        }
                    }
                    ui.add_space(6.0);
                    if ui.button(lang.get("sign.compat_action_choose_cert")).clicked() {
                        state.sign_cert_alias.clear();
                        state.sign_selected_profile = None;
                        state.quick_sign_errors.clear();
                        state.quick_sign_show_create_cert = false;
                    }
                });
            });
    } else {
        // Compatible cert selected - offer to duplicate the previous profile if one was remembered
        if let Some(prev_id) = state.sign_profile_before_compat_change.clone() {
            if prev_id != "__none__" {
                let profile_name = state.vault.profiles().unwrap_or_default()
                    .iter()
                    .find(|p| p.id == prev_id)
                    .map(|p| p.name.clone());

                if let Some(name) = profile_name {
                    let new_cert = state.sign_cert_alias.clone();
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(rusty_ui::tokens::SUCCESS_BG)
                        .inner_margin(egui::Margin::same(8))
                        .corner_radius(rusty_ui::theme::radius(rusty_ui::tokens::RADIUS_LG))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{}",
                                    lang.get("sign.compat_profile_offer")
                                        .replace("{name}", &name)
                                        .replace("{cert}", &new_cert)
                                ))
                                .small()
                                .color(theme::GREEN_SOFT),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui.button(RichText::new(lang.get("sign.compat_profile_create")).strong()).clicked() {
                                    create_profile_copy(state, &prev_id, &new_cert);
                                }
                                ui.add_space(6.0);
                                if ui.button(lang.get("sign.compat_profile_skip")).clicked() {
                                    state.sign_profile_before_compat_change = None;
                                }
                            });
                        });
                } else {
                    // Profile no longer exists - clear the tracker
                    state.sign_profile_before_compat_change = None;
                }
            } else {
                state.sign_profile_before_compat_change = None;
            }
        }
    }
}

/// When PS1 files are selected and the primary cert is Ed25519, try to auto-switch
/// to the first compatible (non-Ed25519) cert in the provided alt list.
pub fn try_auto_switch_cert(state: &mut AppState, alt_aliases: &[String]) {
    if alt_aliases.is_empty() {
        return;
    }
    let has_ps1 = state.sign_files.iter()
        .any(|f| crate::signing::authenticode::is_authenticode_target(f));
    if !has_ps1 {
        return;
    }
    let primary_is_ed25519 = state.vault.get_cert(&state.sign_cert_alias).ok()
        .map(|c| c.algorithm == crate::vault::types::KeyAlgorithm::Ed25519)
        .unwrap_or(false);
    if !primary_is_ed25519 {
        return;
    }
    for alt in alt_aliases {
        let is_compat = state.vault.get_cert(alt).ok()
            .map(|c| c.algorithm != crate::vault::types::KeyAlgorithm::Ed25519)
            .unwrap_or(false);
        if is_compat {
            state.sign_cert_alias = alt.clone();
            return;
        }
    }
}

fn show_inline_cert_create(ui: &mut Ui, state: &mut AppState) {
    use crate::cert::CertBuilder;
    use crate::vault::types::KeyAlgorithm;
    let lang = state.lang.clone();

    let cert_gen_in_progress = state.bg_cert_gen.as_ref()
        .map(|b| b.context == crate::app::BgCertContext::QuickSignInline)
        .unwrap_or(false);

    ui.label(
        RichText::new(lang.get("sign.compat_inline_title"))
            .strong()
            .color(theme::GREEN_SOFT),
    );
    ui.add_space(8.0);

    // Authenticode (Windows) refuse Ed25519 : tous les autres types sont proposés.
    let algo_options: Vec<KeyAlgorithm> = KeyAlgorithm::ALL.into_iter().filter(|a| *a != KeyAlgorithm::Ed25519).collect();

    if state.new_cert.algorithm == KeyAlgorithm::Ed25519 {
        state.new_cert.algorithm = KeyAlgorithm::Rsa2048;
    }

    egui::Grid::new("qs_inline_cert_grid")
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(RichText::new(lang.get("cert.alias")).small());
            ui.add(
                egui::TextEdit::singleline(&mut state.new_cert.alias)
                    .desired_width(220.0)
                    .hint_text("RSA Code Signing"),
            );
            ui.end_row();

            ui.label(RichText::new(lang.get("cert.cn")).small());
            ui.add(
                egui::TextEdit::singleline(&mut state.new_cert.common_name)
                    .desired_width(220.0)
                    .hint_text("Code Signing"),
            );
            ui.end_row();

            ui.label(RichText::new(lang.get("cert.algorithm")).small());
            egui::ComboBox::from_id_salt("qs_inline_algo")
                .selected_text(state.new_cert.algorithm.to_string())
                .width(140.0)
                .show_ui(ui, |ui| {
                    for a in &algo_options {
                        ui.selectable_value(&mut state.new_cert.algorithm, a.clone(), a.to_string());
                    }
                });
            ui.end_row();

            crate::ui::validity_rows(ui, &lang, &mut state.new_cert);
        });

    ui.add_space(8.0);

    if cert_gen_in_progress {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(RichText::new(state.bg_cert_gen.as_ref().map(|b| b.label.as_str()).unwrap_or("")).small().weak());
        });
    } else {
        ui.horizontal(|ui| {
            let can_create = !state.new_cert.alias.is_empty() && !state.new_cert.common_name.is_empty();
            if ui.add_enabled(
                can_create,
                egui::Button::new(
                    RichText::new(lang.get("sign.compat_inline_create"))
                        .strong()
                        .color(theme::GREEN_SOFT),
                ),
            ).clicked() {
                let builder = CertBuilder {
                    alias: state.new_cert.alias.clone(),
                    algorithm: state.new_cert.algorithm.clone(),
                    common_name: state.new_cert.common_name.clone(),
                    org: state.new_cert.org.clone(),
                    country: state.new_cert.country.clone(),
                    email: state.new_cert.email.clone(),
                    valid_days: state.new_cert.valid_days,
                    not_before: state.new_cert.not_before(),
                };
                let is_rsa = state.new_cert.algorithm.is_rsa();
                if is_rsa {
                    let (tx, rx) = std::sync::mpsc::channel();
                    let label = format!("{} {}...", lang.get("cert.btn_create"), state.new_cert.algorithm);
                    std::thread::spawn(move || { tx.send(builder.build()).ok(); });
                    state.bg_cert_gen = Some(crate::app::BgCertGen {
                        rx, label, context: crate::app::BgCertContext::QuickSignInline,
                    });
                } else {
                    match builder.build() {
                        Ok(entry) => {
                            let alias = entry.alias.clone();
                            match state.vault.add_certificate(entry) {
                                Ok(()) => {
                                    let profile_id = state.sign_selected_profile.clone();
                                    state.sign_cert_alias = alias.clone();
                                    state.sign_profile_before_compat_change = None;
                                    state.quick_sign_errors.clear();
                                    state.quick_sign_show_create_cert = false;
                                    state.new_cert = crate::app::NewCertForm::default();
                                    state.status_msg = Some((lang.get("cert.created_ok").to_string(), theme::GREEN));
                                    if let Some(pid) = profile_id {
                                        state.quick_sign_offer_add_cert_to_profile = Some((alias, pid));
                                    }
                                }
                                Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
                            }
                        }
                        Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
                    }
                }
            }
            ui.add_space(8.0);
            if ui.button(lang.get("sign.compat_inline_cancel")).clicked() {
                state.quick_sign_show_create_cert = false;
                state.new_cert = crate::app::NewCertForm::default();
            }
        });
    }
}

fn create_profile_copy(state: &mut AppState, source_id: &str, new_cert_alias: &str) {
    let old = state.vault.profiles().unwrap_or_default()
        .iter()
        .find(|p| p.id == source_id)
        .cloned();

    if let Some(old_profile) = old {
        let new_id = uuid::Uuid::new_v4().to_string();
        let new_profile = crate::vault::types::Profile {
            id: new_id.clone(),
            name: format!("{} ({})", old_profile.name, new_cert_alias),
            cert_alias: new_cert_alias.to_string(),
            cert_aliases: vec![],
            default_metadata: old_profile.default_metadata.clone(),
        };
        if state.vault.add_profile(new_profile).is_ok() {
            state.sign_selected_profile = Some(new_id);
            state.sign_cert_alias = new_cert_alias.to_string();
            state.sign_profile_before_compat_change = None;
            state.quick_sign_errors.clear();
            state.status_msg = Some((
                state.lang.get("sign.compat_profile_created").to_string(),
                theme::GREEN,
            ));
        }
    }
}
