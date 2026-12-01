use egui::{RichText, Ui};
use crate::app::AppState;
use crate::cert::{CertBuilder, import_file};
use crate::vault::types::{CertEntry, KeyAlgorithm};
use crate::ui::theme;
use chrono::Utc;

pub fn show(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();

    if state.vault.is_locked() {
        ui.label(RichText::new(format!("{}", lang.get("common.vault_locked"))).color(theme::YELLOW));
        return;
    }

    ui.heading(RichText::new(lang.get("cert.title")).size(18.0).strong());
    ui.separator();
    ui.add_space(4.0);

    ui.columns(2, |cols| {
        cols[0].group(|ui| {
            show_cert_list(ui, state);
        });
        cols[1].group(|ui| {
            show_cert_actions(ui, state);
        });
    });
}

fn show_cert_list(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();
    ui.label(RichText::new(lang.get("cert.list")).strong());
    ui.add_space(4.0);

    let certs: Vec<_> = state.vault.certificates()
        .unwrap_or_default()
        .into_iter()
        .cloned()
        .collect();

    if certs.is_empty() {
        ui.label(RichText::new(lang.get("cert.none")).weak().italics());
        return;
    }

    let now = Utc::now();

    egui::ScrollArea::vertical().id_salt("cert_list").show(ui, |ui| {
        for cert in &certs {
            let selected = state.selected_cert.as_deref() == Some(cert.alias.as_str());
            let days_left = cert.expires_at
                .map(|e| (e - now).num_days())
                .unwrap_or(9999);
            let exp_color = if days_left < 0 {
                theme::RED
            } else {
                theme::expiry_color(days_left as u64)
            };

            ui.horizontal(|ui| {
                // Origine à gauche : créé ici, importé PEM ou DER.
                let badge = state.lang.get(cert.origin.key()).to_string();
                ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new(badge).small().monospace().color(theme::GRAY)))
                    .on_hover_text(lang.get("cert.origin_help"));
                let label = RichText::new(format!("{}", cert.alias))
                    .strong()
                    .color(if selected { theme::GREEN_SOFT } else { egui::Color32::WHITE });

                if ui.selectable_label(selected, label).clicked() {
                    state.selected_cert = Some(cert.alias.clone());
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let exp_label = if days_left < 0 {
                        lang.get("cert.expired_badge").to_string()
                    } else {
                        lang.fmt("cert.days_short", &[("n", &days_left.to_string())])
                    };
                    ui.label(RichText::new(exp_label).small().color(exp_color));
                    ui.label(RichText::new(cert.algorithm.to_string()).small().weak());
                });
            });
        }
    });
}

fn show_cert_actions(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();

    // Handle background cert gen result (CertPanel context only)
    if matches!(state.bg_cert_result.as_ref(), Some((crate::app::BgCertContext::CertPanel, _))) {
        let (_, result) = state.bg_cert_result.take().unwrap();
        match result {
            Ok(entry) => {
                let alias = entry.alias.clone();
                match state.vault.add_certificate(entry) {
                    Ok(()) => {
                        state.status_msg = Some((lang.get("cert.created_ok").to_string(), theme::GREEN));
                        state.selected_cert = Some(alias.clone());
                        state.new_cert = crate::app::NewCertForm::default();
                        state.audit.append(crate::audit::AuditEntry::new(
                            crate::audit::AuditAction::CertCreate,
                            "operator".into(), None, None, Some(alias), None, true,
                        )).ok();
                    }
                    Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
                }
            }
            Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
        }
    }

    if let Some(alias) = state.selected_cert.clone() {
        if let Ok(cert) = state.vault.get_cert(&alias).cloned() {
            show_cert_detail(ui, state, &cert);
            return;
        }
    }

    egui::CollapsingHeader::new(RichText::new(lang.get("cert.create_new")).strong())
        .default_open(true)
        .show(ui, |ui| {
            show_create_form(ui, state);
        });

    ui.add_space(8.0);

    egui::CollapsingHeader::new(RichText::new(lang.get("cert.import")).strong())
        .show(ui, |ui| {
            show_import_form(ui, state);
        });
}

fn show_cert_detail(ui: &mut Ui, state: &mut AppState, cert: &CertEntry) {
    let lang = state.lang.clone();
    let now = Utc::now();

    ui.label(RichText::new(format!("{}", cert.alias)).size(16.0).strong());
    // Renommer (les profils qui utilisent ce certificat suivent).
    ui.horizontal(|ui| {
        let id = egui::Id::new(("cert_rename", &cert.alias));
        let mut name: String = ui.ctx().data(|d| d.get_temp(id)).unwrap_or_else(|| cert.alias.clone());
        ui.add(egui::TextEdit::singleline(&mut name).desired_width(200.0));
        let changed = name.trim() != cert.alias && !name.trim().is_empty();
        if ui.add_enabled(changed, egui::Button::new(lang.get("cert.rename"))).clicked() {
            match state.vault.rename_certificate(&cert.alias, &name) {
                Ok(()) => {
                    state.selected_cert = Some(name.trim().to_string());
                    state.status_msg = Some((lang.get("cert.renamed_ok").to_string(), theme::GREEN));
                    ui.ctx().data_mut(|d| d.remove::<String>(id));
                    return;
                }
                Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
            }
        }
        ui.ctx().data_mut(|d| d.insert_temp(id, name));
    });
    ui.add_space(4.0);

    egui::Grid::new("cert_detail_grid").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
        ui.label(RichText::new(lang.get("cert.cn")).weak());
        ui.label(&cert.subject_cn);
        ui.end_row();

        if !cert.subject_email.is_empty() {
            ui.label(RichText::new(lang.get("cert.email")).weak());
            ui.label(&cert.subject_email);
            ui.end_row();
        }

        ui.label(RichText::new(lang.get("cert.algorithm")).weak());
        ui.label(cert.algorithm.to_string());
        ui.end_row();

        ui.label(RichText::new(lang.get("cert.created")).weak());
        ui.label(cert.created_at.format("%Y-%m-%d").to_string());
        ui.end_row();

        ui.label(RichText::new(lang.get("cert.origin")).weak());
        ui.label(lang.get(cert.origin.key()));
        ui.end_row();

        if let Some(exp) = cert.expires_at {
            let days = (exp - now).num_days();
            ui.label(RichText::new(lang.get("cert.expires")).weak());
            let exp_col = if days < 0 { theme::RED } else { theme::expiry_color(days as u64) };
            ui.label(RichText::new(exp.format("%Y-%m-%d").to_string()).color(exp_col));
            ui.end_row();
        }

        ui.label(RichText::new(lang.get("cert.fingerprint")).weak());
        ui.label(RichText::new(&cert.fingerprint).small().monospace());
        ui.end_row();

        let has_key = !cert.private_key_pkcs8_der_b64.is_empty();
        // Clé publique d'une clé de signature externe : la clé privée est sur la carte.
        let token = cert.key_profile.as_ref().and_then(|id| state.keys.profiles.iter().find(|p| &p.id == id)).map(|p| p.name.clone());
        ui.label(RichText::new(lang.get("cert.private_key")).weak());
        ui.label(if has_key {
            RichText::new(lang.get("cert.key_present")).color(theme::GREEN)
        } else if let Some(name) = &token {
            RichText::new(lang.fmt("cert.key_on_token", &[("name", name)])).color(theme::GREEN)
        } else {
            RichText::new(lang.get("cert.key_not_stored")).color(theme::GRAY)
        });
        ui.end_row();
    });

    ui.add_space(8.0);

    ui.horizontal(|ui| {
        if ui.button(lang.get("cert.export_pem")).clicked() {
            if let Some(dest) = rfd::FileDialog::new()
                .set_file_name(format!("{}.crt.pem", cert.alias))
                .add_filter("PEM", &["pem", "crt"])
                .save_file()
            {
                match std::fs::write(&dest, &cert.certificate_pem) {
                    Ok(()) => state.status_msg = Some((lang.get("cert.exported_ok").to_string(), theme::GREEN)),
                    Err(e) => state.status_msg = Some((crate::error::AppError::from(e).localized(&state.lang), theme::RED)),
                }
            }
        }

        if ui.button(lang.get("cert.export_der")).clicked() {
            if let Ok(der) = crate::cert::export_public_der(cert) {
                if let Some(dest) = rfd::FileDialog::new()
                    .set_file_name(format!("{}.cer", cert.alias))
                    .add_filter("DER", &["cer", "der"])
                    .save_file()
                {
                    match std::fs::write(&dest, &der) {
                        Ok(()) => state.status_msg = Some((lang.get("cert.exported_ok").to_string(), theme::GREEN)),
                        Err(e) => state.status_msg = Some((crate::error::AppError::from(e).localized(&state.lang), theme::RED)),
                    }
                }
            }
        }
    });

    ui.add_space(4.0);

    if ui.button(RichText::new(lang.get("cert.back")).weak()).clicked() {
        state.selected_cert = None;
    }

    ui.add_space(4.0);

    let alias_clone = cert.alias.clone();
    if ui.button(RichText::new(format!("{}", lang.get("cert.delete")))
        .color(theme::RED_DANGER))
        .clicked()
    {
        state.confirm_delete_cert = Some(alias_clone);
    }

    if let Some(ref alias_to_del) = state.confirm_delete_cert.clone() {
        egui::Window::new(lang.get("common.confirm"))
            .resizable(false)
            .collapsible(false)
            .show(ui.ctx(), |ui| {
                ui.label(format!("{} '{}'?", lang.get("cert.confirm_delete"), alias_to_del));
                ui.horizontal(|ui| {
                    if ui.button(RichText::new(lang.get("common.yes")).color(theme::RED_DANGER)).clicked() {
                        let _ = state.vault.remove_certificate(alias_to_del);
                        state.selected_cert = None;
                        state.confirm_delete_cert = None;
                        state.audit.append(crate::audit::AuditEntry::new(
                            crate::audit::AuditAction::CertDelete,
                            "operator".into(), None, None,
                            Some(alias_to_del.clone()), None, true,
                        )).ok();
                    }
                    if ui.button(lang.get("common.no")).clicked() {
                        state.confirm_delete_cert = None;
                    }
                });
            });
    }

    if !cert.history.is_empty() {
        ui.add_space(8.0);
        ui.collapsing(lang.get("cert.history"), |ui| {
            for h in &cert.history {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(h.replaced_at.format("%Y-%m-%d").to_string()).small().weak());
                    ui.label(RichText::new(&h.reason).small());
                });
            }
        });
    }
}

fn show_create_form(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();
    let cert_gen_in_progress = state.bg_cert_gen.as_ref()
        .map(|b| b.context == crate::app::BgCertContext::CertPanel)
        .unwrap_or(false);

    egui::Grid::new("cert_create_grid").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
        ui.label(lang.get("cert.alias"));
        ui.add(egui::TextEdit::singleline(&mut state.new_cert.alias).desired_width(180.0));
        ui.end_row();

        ui.label(lang.get("cert.cn"));
        ui.add(egui::TextEdit::singleline(&mut state.new_cert.common_name).desired_width(180.0));
        ui.end_row();

        ui.label(lang.get("cert.org"));
        ui.add(egui::TextEdit::singleline(&mut state.new_cert.org).desired_width(180.0));
        ui.end_row();

        ui.label(lang.get("cert.country"));
        ui.add(egui::TextEdit::singleline(&mut state.new_cert.country).desired_width(50.0));
        ui.end_row();

        ui.label(lang.get("cert.email"));
        ui.add(egui::TextEdit::singleline(&mut state.new_cert.email)
            .desired_width(180.0)
            .hint_text("user@example.com"));
        ui.end_row();

        crate::ui::validity_rows(ui, &lang, &mut state.new_cert);

        ui.label(lang.get("cert.algorithm"));
        egui::ComboBox::from_id_salt("algo_combo")
            .selected_text(state.new_cert.algorithm.to_string())
            .show_ui(ui, |ui| {
                for a in KeyAlgorithm::ALL {
                    ui.selectable_value(&mut state.new_cert.algorithm, a.clone(), a.to_string());
                }
            });
        ui.end_row();
    });

    ui.add_space(4.0);
    if cert_gen_in_progress {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(RichText::new(state.bg_cert_gen.as_ref().map(|b| b.label.as_str()).unwrap_or("")).small().weak());
        });
    } else if ui.button(lang.get("cert.btn_create")).clicked() {
        if state.new_cert.alias.is_empty() || state.new_cert.common_name.is_empty() {
            state.status_msg = Some((lang.get("cert.fields_required").to_string(), theme::RED));
        } else {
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
                    rx, label, context: crate::app::BgCertContext::CertPanel,
                });
            } else {
                match builder.build() {
                    Ok(entry) => {
                        let alias = entry.alias.clone();
                        match state.vault.add_certificate(entry) {
                            Ok(()) => {
                                state.status_msg = Some((lang.get("cert.created_ok").to_string(), theme::GREEN));
                                state.selected_cert = Some(alias.clone());
                                state.new_cert = crate::app::NewCertForm::default();
                                state.audit.append(crate::audit::AuditEntry::new(
                                    crate::audit::AuditAction::CertCreate,
                                    "operator".into(), None, None, Some(alias), None, true,
                                )).ok();
                            }
                            Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
                        }
                    }
                    Err(e) => state.status_msg = Some((e.localized(&state.lang), theme::RED)),
                }
            }
        }
    }
}

/// Importe un fichier de certificat (PEM ou DER, détecté par le contenu) dans le coffre ;
/// toute erreur (fichier illisible, coffre verrouillé…) est affichée, jamais ignorée.
fn import_cert_file(state: &mut AppState, path: &std::path::Path) {
    let lang = state.lang.clone();
    let alias = if state.import_cert_alias.is_empty() {
        path.file_stem().unwrap_or_default().to_string_lossy().to_string()
    } else {
        state.import_cert_alias.clone()
    };
    let result = std::fs::read(path)
        .map_err(crate::error::AppError::from)
        .and_then(|bytes| import_file(alias.clone(), &bytes))
        // Nom déjà pris : « nom (2) », l'existant n'est jamais remplacé.
        .and_then(|entry| state.vault.add_certificate_unique(entry));
    match result {
        Ok(final_alias) => {
            let msg = if final_alias == alias {
                lang.get("cert.imported_ok").to_string()
            } else {
                lang.fmt("cert.imported_renamed", &[("name", &final_alias)])
            };
            let alias = final_alias;
            state.status_msg = Some((msg, theme::GREEN));
            state.selected_cert = Some(alias.clone());
            state.import_cert_alias.clear();
            state.audit.append(crate::audit::AuditEntry::new(
                crate::audit::AuditAction::CertImport,
                "operator".into(), None, None, Some(alias), None, true,
            )).ok();
        }
        Err(e) => {
            log::warn!("Import de certificat refusé : {}", e.localized(&state.lang));
            state.status_msg = Some((e.localized(&state.lang), theme::RED));
        }
    }
}

fn show_import_form(ui: &mut Ui, state: &mut AppState) {
    let lang = state.lang.clone();

    ui.horizontal(|ui| {
        ui.label(lang.get("cert.import_alias"));
        ui.add(egui::TextEdit::singleline(&mut state.import_cert_alias).desired_width(180.0));
    });

    ui.add_space(4.0);

    ui.horizontal(|ui| {
        if ui.button(lang.get("cert.import_pem_btn")).clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .add_filter(lang.get("cert.import_filter"), &["pem", "crt", "cer", "der"])
                .pick_file()
            {
                import_cert_file(state, &p);
            }
        }

        if ui.button(lang.get("cert.import_der_btn")).clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .add_filter(lang.get("cert.import_filter"), &["cer", "der", "crt", "pem"])
                .pick_file()
            {
                import_cert_file(state, &p);
            }
        }
    });

    ui.add_space(4.0);
    ui.label(RichText::new(lang.get("cert.import_note")).small().weak());
}
