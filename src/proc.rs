// =============================================================================
// Lancement de processus externes (signtool, relance de Rusty Seal). Aucun outil du
// système (PowerShell, icacls, explorer…) : leur lancement fait réagir les antivirus,
// les API natives les remplacent (`crate::native`).
//
// Point unique pour créer une commande : sous Windows, l'application étant en
// sous-système « windows » (sans console), chaque processus enfant console ouvrirait
// sinon une fenêtre noire furtive. `CREATE_NO_WINDOW` l'évite.
// =============================================================================

use std::ffi::OsStr;
use std::process::Command;

/// Drapeau de création Windows : pas de fenêtre console pour le processus enfant.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Crée une `Command` qui n'affiche aucune console (sans effet hors Windows).
pub fn command(program: impl AsRef<OsStr>) -> Command {
    // `mut` ne sert qu'à l'option Windows ci-dessous.
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}
