pub mod audit_panel;
pub mod cert_panel;
pub mod key_panel;
pub mod profile_panel;
pub mod quick_sign_panel;
pub mod settings_panel;
pub mod sign_panel;
pub mod theme;
pub mod vault_panel;
pub mod verify_panel;
pub mod viewer_panel;

/// Champ de mot de passe de la charte : œil à droite qui affiche le texte tant qu'on le
/// maintient (clignement de 140 ms, bordure orange), largeur fixe comme les autres champs.
/// Renvoie la réponse du texte (focus, Entrée).
pub fn password_input(ui: &mut egui::Ui, value: &mut String, width: f32, hint: Option<&str>) -> egui::Response {
    ui.scope(|ui| {
        ui.set_width(width);
        rusty_ui::password_field(ui, value, None, hint)
    })
    .inner
}

/// Lignes « Délivrance / Expiration / Jours de validité » d'une grille de création de
/// certificat : modifier une date recalcule les jours, modifier les jours recalcule
/// l'expiration.
pub fn validity_rows(ui: &mut egui::Ui, lang: &crate::i18n::Lang, form: &mut crate::app::NewCertForm) {
    let date_field = |ui: &mut egui::Ui, value: &mut String| ui.add(egui::TextEdit::singleline(value).desired_width(110.0).hint_text("AAAA-MM-JJ"));
    ui.label(lang.get("cert.issued"));
    let start_changed = date_field(ui, &mut form.start_date).changed();
    ui.end_row();
    ui.label(lang.get("cert.expiry_date"));
    let end_changed = date_field(ui, &mut form.end_date).changed();
    ui.end_row();
    ui.label(lang.get("cert.valid_days"));
    let days_changed = ui.add(egui::DragValue::new(&mut form.valid_days).range(1..=36_500)).changed();
    ui.end_row();
    if end_changed {
        if let Some(d) = crate::app::days_between_iso(&form.start_date, &form.end_date) {
            form.valid_days = d;
        }
    } else if start_changed || days_changed {
        if chrono::NaiveDate::parse_from_str(form.start_date.trim(), "%Y-%m-%d").is_ok() {
            form.end_date = crate::app::add_days_iso(&form.start_date, form.valid_days);
        }
    }
    let bad = |v: &str| chrono::NaiveDate::parse_from_str(v.trim(), "%Y-%m-%d").is_err();
    if bad(&form.start_date) || bad(&form.end_date) {
        ui.label("");
        ui.label(egui::RichText::new(lang.get("cert.date_invalid")).small().color(crate::ui::theme::RED));
        ui.end_row();
    }
}
