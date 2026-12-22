//! Intégration des coffres à l'explorateur de fichiers : un fichier `.rsvc` porte sa
//! propre icône de document (bouclier ambré sur feuille sombre, distincte de l'icône du
//! programme) et s'ouvre dans Rusty Seal par double-clic.
//!
//! Le mécanisme (registre de l'utilisateur sous Windows, sans droits administrateur ;
//! type MIME et `.desktop` sous Linux) est dans le kit (`rusty_core::shell`). L'extension
//! n'est jamais prise à un autre programme qui l'aurait déjà réclamée.

use crate::workdir::APP_ID;
use rusty_core::shell::{DocumentType, FileType};
use std::path::PathBuf;

/// Extension des coffres de certificats (sans le point).
pub const VAULT_EXTENSION: &str = "rsvc";
/// Type MIME propre des coffres (Linux).
pub const MIME_VAULT: &str = "application/x-rusty-seal-vault";
/// Numéro de l'icône de document dans les ressources de l'exe (voir `build.rs`).
const ICON_VAULT: u16 = 2;

/// Rusty Seal comme programme des coffres, avec leur icône de document.
pub fn vault_file_type(lang: &crate::i18n::Lang) -> FileType {
    let ext = format!(".{VAULT_EXTENSION}");
    let description = lang.get("settings.vault_files_type").to_string();
    FileType {
        app_id: APP_ID.into(),
        app_name: "Rusty Seal".into(),
        description: description.clone(),
        extensions: vec![ext.clone()],
        mime_types: vec![MIME_VAULT.into()],
        documents: vec![DocumentType {
            extension: ext,
            mime_type: MIME_VAULT.into(),
            description,
            icon_resource: ICON_VAULT,
            icon_png: include_bytes!("../assets/doc/doc-rsvc-256.png"),
        }],
    }
}

fn exe() -> std::io::Result<PathBuf> {
    std::env::current_exe()
}

/// Inscrit ou retire l'ouverture des coffres par Rusty Seal.
pub fn set_vault_files(lang: &crate::i18n::Lang, on: bool) -> std::io::Result<()> {
    let ft = vault_file_type(lang);
    if on { exe().and_then(|e| ft.register(&e)) } else { ft.unregister() }
}

/// Au démarrage : inscription déjà faite réécrite avec l'emplacement actuel du programme
/// (application portable : le dossier a pu changer) et dans la langue en cours.
pub fn refresh(lang: &crate::i18n::Lang) {
    let ft = vault_file_type(lang);
    if ft.is_registered() {
        if let Err(e) = exe().and_then(|e| ft.register(&e)) {
            log::warn!("Coffres dans l'explorateur non mis à jour : {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_de_coffre_avec_icone_de_document() {
        let lang = crate::i18n::Lang::load(&std::env::temp_dir().join("rusty_seal_lang_test"), "EN_en");
        let ft = vault_file_type(&lang);
        assert_eq!(ft.extensions, vec![".rsvc".to_string()]);
        assert_eq!(ft.documents.len(), 1);
        let doc = &ft.documents[0];
        assert_eq!(doc.icon_resource, 2);
        assert_eq!(doc.mime_type, MIME_VAULT);
        assert!(doc.icon_png.starts_with(b"\x89PNG"), "icône PNG embarquée");
        assert!(!doc.description.is_empty());
    }
}
