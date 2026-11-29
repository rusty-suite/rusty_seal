//! Écriture sûre et sauvegarde des fichiers de données de l'utilisateur.
//!
//! Pourquoi : un fichier illisible (corrompu, format d'une version future) ne doit
//! jamais être écrasé silencieusement par des valeurs par défaut à la prochaine
//! sauvegarde : on en garde une copie `<nom>.bak-<date>` et on prévient l'utilisateur.
use std::path::{Path, PathBuf};

/// Copie un fichier illisible vers `<nom>.bak-<AAAA-MM-JJ>` (`-2`, `-3`… si une copie
/// différente existe déjà ce jour-là). Idempotent : une copie identique est réutilisée.
pub fn backup_unreadable(path: &Path) -> Option<PathBuf> {
    let content = std::fs::read(path).ok()?;
    let date = chrono::Local::now().format("%Y-%m-%d").to_string();
    for n in 1..100 {
        let suffix = if n == 1 { date.clone() } else { format!("{date}-{n}") };
        let mut name = path.file_name()?.to_os_string();
        name.push(format!(".bak-{suffix}"));
        let dest = path.with_file_name(name);
        match std::fs::read(&dest) {
            Ok(existing) if existing == content => return Some(dest),
            Ok(_) => continue,
            Err(_) => return std::fs::write(&dest, &content).ok().map(|_| dest),
        }
    }
    None
}

/// Écrit via un fichier temporaire puis renomme : une coupure en cours d'écriture ne
/// laisse jamais un fichier de données tronqué.
pub fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sauvegarde_idempotente() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("vaults.json");
        std::fs::write(&f, "illisible").unwrap();
        let a = backup_unreadable(&f).unwrap();
        assert_eq!(a, backup_unreadable(&f).unwrap());
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "illisible");
        std::fs::write(&f, "autre").unwrap();
        let c = backup_unreadable(&f).unwrap();
        assert_ne!(a, c);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "illisible");
    }

    #[test]
    fn ecriture_atomique_remplace_sans_reste() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x");
        write_atomic(&f, b"a").unwrap();
        write_atomic(&f, b"b").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"b");
        assert!(!d.path().join("x.tmp").exists());
    }
}
