//! Mode terminal : signer un lot de fichiers avec une clé de signature (un seul PIN pour
//! tout le lot), vérifier des fichiers, lister les clés. Sans fenêtre, utilisable dans un
//! script de publication.
//!
//! ```text
//! rusty_seal sign --key "<clé>" [--no-timestamp | --timestamp <url>] <fichiers...>
//! rusty_seal verify <fichiers...>
//! rusty_seal list-keys
//! ```
//!
//! Le mot de passe d'une clé PFX vient de la variable d'environnement
//! `RUSTY_SEAL_PFX_PASSWORD` (jamais en argument : il resterait dans l'historique).
//! Codes de sortie : 0 = tout est signé / valide, 1 = au moins un échec, 2 = usage.

use crate::i18n::Lang;
use crate::keys::{self, KeyProfile};
use crate::viewer::FileCerts;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

/// Variable d'environnement du mot de passe d'une clé PFX.
pub const PFX_PASSWORD_ENV: &str = "RUSTY_SEAL_PFX_PASSWORD";

/// Commandes reconnues en premier argument.
const COMMANDS: &[&str] = &["sign", "verify", "list-keys", "help", "--help", "-h"];

/// Les arguments demandent-ils le mode terminal ?
pub fn is_cli(args: &[String]) -> bool {
    args.first().is_some_and(|a| COMMANDS.contains(&a.as_str()))
}

/// Rattache la sortie à la console du terminal qui a lancé le programme (le binaire de
/// publication est en sous-système « windows », sans console à lui).
#[cfg(windows)]
fn attach_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    // SAFETY : appel Win32 sans pointeur ; un échec (pas de console parente, sortie déjà
    // redirigée) laisse simplement les sorties standard telles quelles.
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_console() {}

/// Exécute la commande et renvoie le code de sortie.
pub fn run(args: &[String], workdir: &Path, lang: &Lang) -> i32 {
    attach_console();
    let rest = &args[1..];
    match args[0].as_str() {
        "sign" => sign(rest, workdir, lang),
        "verify" => verify(rest, lang),
        "list-keys" => list_keys(workdir, lang),
        _ => {
            println!("{}", lang.get("cli.usage"));
            0
        }
    }
}

/// Retrouve un profil par nom (sans casse) ou identifiant ; seul profil si `--key` absent.
fn find_profile<'a>(profiles: &'a [KeyProfile], key: Option<&str>) -> Option<&'a KeyProfile> {
    match key {
        Some(k) => profiles.iter().find(|p| p.id == k || p.name.eq_ignore_ascii_case(k)),
        None if profiles.len() == 1 => profiles.first(),
        None => None,
    }
}

fn list_keys(workdir: &Path, lang: &Lang) -> i32 {
    let profiles = keys::load(workdir);
    if profiles.is_empty() {
        println!("{}", lang.get("cli.no_keys"));
        return 1;
    }
    // Chaque clé est vérifiée comme avant une signature (sans PIN : le PIN n'est demandé
    // qu'au moment de signer). Un PFX demande son mot de passe : seule sa présence compte.
    for p in &profiles {
        // Titulaire relu dans Windows quand la clé répond (le nom enregistré a pu être abîmé
        // par une ancienne version).
        let (subject, state) = match keys::check(p, &pfx_password(p)) {
            keys::Availability::Ready { subject, .. } => (subject, lang.get("cli.key_ready").to_string()),
            keys::Availability::Unavailable { reason, detail } => (p.subject.clone(), crate::ui::key_panel::reason_text(lang, reason, &detail)),
        };
        println!("{}  —  {}
    {state}", p.name, keys::common_name(&subject));
    }
    0
}

/// Mot de passe d'une clé PFX (variable d'environnement), vide pour une carte.
fn pfx_password(profile: &KeyProfile) -> String {
    if profile.needs_password() { std::env::var(PFX_PASSWORD_ENV).unwrap_or_default() } else { String::new() }
}

fn sign(rest: &[String], workdir: &Path, lang: &Lang) -> i32 {
    let mut key = None;
    let mut timestamp: Option<String> = None;
    let mut files = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key = it.next().cloned(),
            "--timestamp" => timestamp = it.next().cloned(),
            "--no-timestamp" => timestamp = Some(String::new()),
            _ => files.push(PathBuf::from(a)),
        }
    }
    if files.is_empty() {
        eprintln!("{}", lang.get("cli.usage"));
        return 2;
    }
    if let Some(missing) = files.iter().find(|f| !f.is_file()) {
        eprintln!("{}", lang.fmt("cli.missing_file", &[("file", &missing.display().to_string())]));
        return 2;
    }
    let profiles = keys::load(workdir);
    let Some(profile) = find_profile(&profiles, key.as_deref()) else {
        eprintln!("{}", lang.get("cli.key_not_found"));
        for p in &profiles {
            eprintln!("  {}", p.name);
        }
        return 2;
    };
    let mut profile = profile.clone();
    if let Some(ts) = timestamp {
        profile.timestamp_url = ts;
    }
    if cfg!(not(windows)) {
        eprintln!("{}", lang.get("cli.windows_only"));
        return 1;
    }
    let password = pfx_password(&profile);

    println!("{}", lang.fmt("cli.signing", &[("n", &files.len().to_string()), ("key", &profile.name)]));
    let opts = keys::job::Options { out_dir: None, overwrite: true, create_copy: false, copy_prefix: String::new() };
    let progress = Arc::new(AtomicUsize::new(0));
    let text = |r: keys::Reason, d: &str| crate::ui::key_panel::reason_text(lang, r, d);
    let result = keys::job::run(&files, &profile, &password, profile.metadata.clone(), &opts, &progress, &text);

    // Journal d'audit, comme depuis la fenêtre.
    let mut audit = crate::audit::AuditLog::load(workdir.join("audit.log"));
    for e in result.audit_entries {
        if let Err(err) = audit.append(e) {
            log::warn!("journal d'audit : {err}");
        }
    }
    for e in &result.errors {
        eprintln!("{} {e}", lang.get("cli.fail"));
    }
    // Relecture : signataire et horodatage réellement présents dans chaque fichier.
    let signed: Vec<PathBuf> = result.pairs.iter().map(|(t, _)| t.clone()).collect();
    let mut all_ok = result.errors.is_empty() && result.ok_count == files.len();
    for (path, found) in crate::viewer::inspect(&signed) {
        all_ok &= print_result(&path, &found, lang);
    }
    println!("{}", lang.fmt("cli.summary", &[("ok", &result.ok_count.to_string()), ("n", &files.len().to_string())]));
    if all_ok {
        0
    } else {
        1
    }
}

fn verify(files: &[String], lang: &Lang) -> i32 {
    if files.is_empty() {
        eprintln!("{}", lang.get("cli.usage"));
        return 2;
    }
    let paths: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
    let mut all_ok = true;
    for (path, found) in crate::viewer::inspect(&paths) {
        all_ok &= print_result(&path, &found, lang);
    }
    if all_ok {
        0
    } else {
        1
    }
}

/// Une ligne par fichier : signataire, émetteur, horodatage. Renvoie `true` si signé.
fn print_result(path: &Path, found: &FileCerts, lang: &Lang) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    match found {
        FileCerts::Authenticode { signer: Some(c), timestamp, status, .. } => {
            let ts = match timestamp {
                Some(t) => lang.fmt("cli.timestamped", &[("by", &keys::common_name(&t.subject))]),
                None => lang.get("cli.no_timestamp").to_string(),
            };
            println!("{} {name} : {} ({}) · {} · {status}", lang.get("cli.ok"), keys::common_name(&c.subject), keys::common_name(&c.issuer), ts);
            true
        }
        FileCerts::Sidecar { signer, verified: Ok(()), .. } => {
            let who = signer.as_ref().map(|c| keys::common_name(&c.subject)).unwrap_or_default();
            println!("{} {name} : {who} (.sig)", lang.get("cli.ok"));
            true
        }
        FileCerts::Sidecar { verified: Err(e), .. } | FileCerts::Error(e) => {
            println!("{} {name} : {e}", lang.get("cli.fail"));
            false
        }
        _ => {
            println!("{} {name} : {}", lang.get("cli.fail"), lang.get("cli.not_signed"));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeySource;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn cli_commands_are_detected() {
        assert!(is_cli(&s(&["sign", "--key", "a", "x.exe"])));
        assert!(is_cli(&s(&["verify", "x.exe"])));
        assert!(!is_cli(&s(&["--sign", "x.exe"])));
        assert!(!is_cli(&[]));
    }

    #[test]
    fn profile_is_found_by_name_or_alone() {
        let a = KeyProfile::new("Certum".into(), KeySource::WindowsStore { thumbprint: "AA".into() }, String::new());
        let b = KeyProfile::new("Test".into(), KeySource::WindowsStore { thumbprint: "BB".into() }, String::new());
        let both = vec![a.clone(), b];
        assert_eq!(find_profile(&both, Some("certum")).map(|p| &p.name), Some(&"Certum".to_string()));
        assert!(find_profile(&both, None).is_none());
        assert_eq!(find_profile(&[a], None).map(|p| p.name.as_str()), Some("Certum"));
    }
}
