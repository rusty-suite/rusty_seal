//! Section « Lecteur de certificats » : un ou plusieurs fichiers (choisis ou glissés), et
//! pour chacun les certificats qu'il porte (voir `crate::viewer`).

use crate::app::AppState;
use crate::viewer::{CertInfo, FileCerts};
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, Tone};
use std::path::PathBuf;

/// Lance la lecture (fil séparé : Windows met une seconde par appel).
fn start(state: &mut AppState, files: Vec<PathBuf>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let list = files.clone();
    std::thread::spawn(move || {
        let _ = tx.send(crate::viewer::inspect(&list));
    });
    state.viewer_files = files;
    state.viewer_results.clear();
    state.viewer_rx = Some(rx);
}

pub fn show(ui: &mut egui::Ui, state: &mut AppState) {
    let lang = state.lang.clone();
    if let Some(r) = state.viewer_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
        state.viewer_results = r;
        state.viewer_rx = None;
    }
    // Fichiers glissés depuis l'explorateur.
    let dropped: Vec<PathBuf> = ui.ctx().input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
    if !dropped.is_empty() {
        start(state, dropped);
    }

    ui.label(Text::Title.rich(lang.get("viewer.title")).color(tk::TEXT_PRIMARY));
    ui.label(Text::Caption.rich(lang.get("viewer.intro")).color(tk::TEXT_SECONDARY));
    ui.add_space(tk::SPACE_3);
    ui.horizontal(|ui| {
        if ui_kit::button_icon(ui, ui_kit::icons::phosphor::FILE_PLUS, lang.get("viewer.choose"), ButtonKind::Primary).clicked() {
            if let Some(files) = rfd::FileDialog::new().set_title(lang.get("viewer.choose")).pick_files() {
                start(state, files);
            }
        }
        if !state.viewer_files.is_empty() && ui_kit::button_icon(ui, ui_kit::icons::REFRESH, lang.get("viewer.reload"), ButtonKind::Secondary).clicked() {
            let files = state.viewer_files.clone();
            start(state, files);
        }
    });
    ui.add_space(tk::SPACE_3);

    if state.viewer_rx.is_some() {
        ui_kit::working(ui, &lang.get("viewer.reading"));
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
        return;
    }
    if state.viewer_results.is_empty() {
        ui_kit::banner(ui, Tone::Info, lang.get("viewer.empty"), Some(lang.get("viewer.empty_help")));
        return;
    }
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        for (path, result) in state.viewer_results.clone() {
            let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            ui.label(Text::Overline.rich(name).color(tk::TEXT_SECONDARY)).on_hover_text(path.display().to_string());
            ui_kit::card(ui, |ui| match &result {
                FileCerts::CertFile(list) => {
                    ui.label(Text::Caption.rich(lang.fmt("viewer.cert_file", &[("n", &list.len().to_string())])).color(tk::TEXT_SECONDARY));
                    for (i, c) in list.iter().enumerate() {
                        if i > 0 {
                            ui_kit::row_separator(ui);
                        }
                        cert_rows(ui, &lang, c, &format!("{}-{i}", path.display()));
                    }
                }
                FileCerts::Authenticode { status, message, signer, timestamp } => {
                    let (tone, key) = match status.as_str() {
                        "Valid" => (Tone::Success, "viewer.auth_valid"),
                        "NotSigned" => (Tone::Warning, "viewer.auth_not_signed"),
                        "HashMismatch" => (Tone::Error, "viewer.auth_mismatch"),
                        "UnknownError" if signer.is_some() => (Tone::Warning, "viewer.auth_untrusted"),
                        _ => (Tone::Error, "viewer.auth_invalid"),
                    };
                    let detail = (!message.trim().is_empty()).then_some(message.as_str());
                    ui_kit::banner(ui, tone, lang.get(key), detail);
                    if let Some(c) = signer {
                        ui.label(Text::Label.rich(lang.get("viewer.signer")).color(tk::TEXT_SECONDARY));
                        cert_rows(ui, &lang, c, &format!("{}-s", path.display()));
                    }
                    match timestamp {
                        Some(t) => {
                            ui_kit::row_separator(ui);
                            ui.label(Text::Label.rich(lang.get("viewer.timestamp")).color(tk::TEXT_SECONDARY));
                            cert_rows(ui, &lang, t, &format!("{}-t", path.display()));
                        }
                        None if signer.is_some() => {
                            ui.label(Text::Caption.rich(lang.get("viewer.no_timestamp")).color(tk::WARNING));
                        }
                        None => {}
                    }
                }
                FileCerts::Sidecar { signer, signed_at, verified } => {
                    match verified {
                        Ok(()) => ui_kit::banner(ui, Tone::Success, lang.get("viewer.sig_valid"), None),
                        Err(e) => ui_kit::banner(ui, Tone::Error, lang.get("viewer.sig_invalid"), Some(e)),
                    }
                    ui.label(Text::Caption.rich(lang.fmt("viewer.signed_at", &[("date", signed_at)])).color(tk::TEXT_SECONDARY));
                    if let Some(c) = signer {
                        ui.label(Text::Label.rich(lang.get("viewer.signer")).color(tk::TEXT_SECONDARY));
                        cert_rows(ui, &lang, c, &format!("{}-x", path.display()));
                    }
                }
                FileCerts::Nothing => {
                    ui.label(Text::Body.rich(lang.get("viewer.nothing")).color(tk::TEXT_MUTED));
                }
                FileCerts::Error(e) => ui_kit::banner(ui, Tone::Error, lang.get("viewer.error"), Some(e)),
            });
            ui.add_space(tk::SPACE_2);
        }
    });
}

/// Détails d'un certificat : titulaire, émetteur, validité, type de clé, empreinte.
pub fn cert_rows(ui: &mut egui::Ui, lang: &crate::i18n::Lang, c: &CertInfo, id: &str) {
    let validity_color = if c.days_left < 0 { tk::DANGER } else if c.days_left < 30 { tk::WARNING } else { tk::TEXT_PRIMARY };
    egui::Grid::new(("viewer_cert", id)).num_columns(2).spacing([tk::SPACE_4, tk::SPACE_1]).show(ui, |ui| {
        let row = |ui: &mut egui::Ui, k: &str, v: egui::RichText| {
            ui.label(Text::Label.rich(k).color(tk::TEXT_SECONDARY));
            ui.add(egui::Label::new(v).wrap());
            ui.end_row();
        };
        row(ui, lang.get("viewer.subject"), Text::BodyStrong.rich(crate::keys::common_name(&c.subject)).color(tk::TEXT_PRIMARY));
        let issuer = if c.self_signed { lang.get("viewer.self_signed").to_string() } else { crate::keys::common_name(&c.issuer) };
        row(ui, lang.get("viewer.issuer"), Text::Body.rich(issuer).color(tk::TEXT_PRIMARY));
        let validity = if c.days_left < 0 {
            lang.fmt("viewer.expired", &[("from", &c.not_before), ("to", &c.not_after)])
        } else {
            lang.fmt("viewer.validity", &[("from", &c.not_before), ("to", &c.not_after), ("days", &c.days_left.to_string())])
        };
        row(ui, lang.get("viewer.valid"), Text::Body.rich(validity).color(validity_color));
        let mut kind = c.algorithm.clone();
        if c.code_signing {
            kind.push_str(&format!("  ·  {}", lang.get("viewer.code_signing")));
        }
        row(ui, lang.get("viewer.key"), Text::Body.rich(kind).color(tk::TEXT_PRIMARY));
        row(ui, lang.get("viewer.fingerprint"), Text::MonoSmall.rich(&c.fingerprint).color(tk::TEXT_SECONDARY));
    });
    // Noms complets (organisation, pays…) : sous la grille, en petit.
    egui::CollapsingHeader::new(Text::Caption.rich(lang.get("viewer.full_names"))).id_salt(("viewer_full", id)).show(ui, |ui| {
        ui.label(Text::MonoSmall.rich(format!("{}\n{}", c.subject, c.issuer)).color(tk::TEXT_SECONDARY));
    });
}
