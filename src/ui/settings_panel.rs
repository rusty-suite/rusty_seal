use egui::{RichText, Ui};
use crate::app::AppState;
use crate::ui::theme;

pub fn show(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();

    // ── Coffres : dossier des nouveaux coffres ──────────────────────────────
    ui.group(|ui| {
        ui.label(RichText::new(lang.get("settings.vaults_title")).strong());
        ui.label(RichText::new(lang.get("settings.vault_dir_help")).weak().small());
        let dir = state.vault_default_dir();
        ui.horizontal(|ui| {
            ui.label(RichText::new(dir.display().to_string()).small().monospace());
            if ui.small_button(rusty_ui::icons::rich(rusty_ui::icons::phosphor::FOLDER_OPEN, 14.0)).on_hover_text(lang.get("vault.browse")).clicked() {
                if let Some(d) = rfd::FileDialog::new().set_directory(&dir).pick_folder() {
                    state.set_vault_dir(Some(d));
                }
            }
            if ui.small_button(rusty_ui::icons::rich(rusty_ui::icons::phosphor::ARROW_SQUARE_OUT, 14.0)).on_hover_text(lang.get("vault.open_folder")).clicked() {
                crate::app::open_in_file_manager(&dir);
            }
            if state.vault_dir.is_some() && ui.small_button(lang.get("settings.vault_dir_reset")).clicked() {
                state.set_vault_dir(None);
            }
        });
    });
    ui.add_space(8.0);

    // ── Sign output ─────────────────────────────────────────────────────────
    ui.group(|ui| {
        ui.label(RichText::new(lang.get("settings.sign_output")).strong());
        ui.add_space(4.0);

        ui.label(RichText::new(lang.get("settings.sign_output_mode")).weak().small());
        ui.horizontal(|ui| {
            let same = state.sign_output_dir.is_none();
            if ui.radio(same, lang.get("sign.output_same_dir")).clicked() {
                state.sign_output_dir = None;
            }
            if ui.radio(!same, lang.get("sign.output_custom_dir")).clicked() {
                if state.sign_output_dir.is_none() {
                    if let Some(d) = rfd::FileDialog::new().pick_folder() {
                        state.sign_output_dir = Some(d);
                    }
                }
            }
        });

        if let Some(ref dir) = state.sign_output_dir.clone() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(dir.to_string_lossy().to_string()).small().monospace());
                if ui.small_button(rusty_ui::icons::rich(rusty_ui::icons::phosphor::FOLDER_OPEN, 14.0)).on_hover_text(lang.get("sign.output_pick")).clicked() {
                    if let Some(d) = rfd::FileDialog::new().pick_folder() {
                        state.sign_output_dir = Some(d);
                    }
                }
                if ui.small_button(rusty_ui::icons::rich(rusty_ui::icons::phosphor::X, 14.0)).clicked() {
                    state.sign_output_dir = None;
                }
            });
        }

        ui.add_space(4.0);
        ui.label(RichText::new(lang.get("settings.sign_overwrite")).weak().small());
        ui.horizontal(|ui| {
            if ui.radio(state.sign_overwrite_sig, lang.get("sign.overwrite_sig")).clicked() {
                state.sign_overwrite_sig = true;
            }
            if ui.radio(!state.sign_overwrite_sig, lang.get("sign.skip_existing")).clicked() {
                state.sign_overwrite_sig = false;
            }
        });
    });

    ui.add_space(8.0);

    // ── Clic droit de l'explorateur (Windows, Dolphin, Nautilus) ────────────
    {
        ui.group(|ui| {
            ui.label(RichText::new(lang.get("settings.context_menu")).strong());
            ui.add_space(4.0);
            ui.label(RichText::new(lang.get("settings.context_menu_note")).weak().small());
            ui.add_space(6.0);

            let verb = context_verb(&lang);
            let registered = verb.is_registered();
            let status_text = if registered {
                lang.get("settings.context_menu_registered")
            } else {
                lang.get("settings.context_menu_not_registered")
            };
            let status_color = if registered { theme::GREEN } else { theme::GRAY };

            ui.horizontal(|ui| {
                ui.label(RichText::new(lang.get("settings.context_menu_status")).weak());
                ui.label(RichText::new(status_text).color(status_color).strong());
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button(lang.get("settings.context_menu_register")).clicked() {
                    let done = std::env::current_exe().and_then(|exe| verb.register(&exe));
                    state.status_msg = Some(match done {
                        Ok(()) => (lang.get("settings.context_menu_registered").to_string(), theme::GREEN),
                        Err(e) => (e.to_string(), theme::RED),
                    });
                }
                if registered && ui.button(
                    RichText::new(lang.get("settings.context_menu_unregister")).color(theme::YELLOW)
                ).clicked() {
                    verb.unregister().ok();
                    state.status_msg = Some((
                        lang.get("settings.context_menu_not_registered").to_string(),
                        theme::GRAY,
                    ));
                }
            });
        });
    }

    ui.add_space(8.0);

    // ── Coffres .rsvc : icône de document et ouverture par double-clic ──────
    ui.group(|ui| {
        ui.label(RichText::new(lang.get("settings.vault_files")).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(lang.get("settings.vault_files_note")).weak().small());
        ui.add_space(6.0);

        let registered = crate::explorer::vault_file_type(&lang).is_registered();
        let (status_key, status_color) = if registered {
            ("settings.context_menu_registered", theme::GREEN)
        } else {
            ("settings.context_menu_not_registered", theme::GRAY)
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(lang.get("settings.context_menu_status")).weak());
            ui.label(RichText::new(lang.get(status_key)).color(status_color).strong());
        });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button(lang.get("settings.vault_files_register")).clicked() {
                state.status_msg = Some(match crate::explorer::set_vault_files(&lang, true) {
                    Ok(()) => (lang.get("settings.context_menu_registered").to_string(), theme::GREEN),
                    Err(e) => (e.to_string(), theme::RED),
                });
            }
            if registered && ui.button(
                RichText::new(lang.get("settings.context_menu_unregister")).color(theme::YELLOW)
            ).clicked() {
                state.status_msg = Some(match crate::explorer::set_vault_files(&lang, false) {
                    Ok(()) => (lang.get("settings.context_menu_not_registered").to_string(), theme::GRAY),
                    Err(e) => (e.to_string(), theme::RED),
                });
            }
        });
    });
}

/// Entrée « Signer avec Rusty Seal » du clic droit, sur tous les fichiers. La clé
/// « RustySeal » est celle des versions précédentes : une entrée déjà inscrite est reprise.
pub fn context_verb(lang: &crate::i18n::Lang) -> rusty_core::shell::Verb {
    rusty_core::shell::Verb {
        key: "RustySeal".into(),
        label: lang.get("settings.context_menu_label").to_string(),
        args: vec!["--sign".into()],
        extensions: vec![],
        mime_types: vec![],
    }
}

/// Au démarrage : entrée déjà inscrite réécrite avec l'emplacement actuel du programme
/// (application portable) et le libellé de la langue en cours.
pub fn refresh_context_menu(lang: &crate::i18n::Lang) {
    let verb = context_verb(lang);
    if verb.is_registered() {
        if let Err(e) = std::env::current_exe().and_then(|exe| verb.register(&exe)) {
            log::warn!("Clic droit non mis à jour : {e}");
        }
    }
}
