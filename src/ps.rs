//! Lancement de Windows PowerShell 5.1 pour un script, avec un échange JSON fiable.
//!
//! Point unique pour les clés (`keys::powershell`) et le lecteur de certificats
//! (`viewer`) :
//!
//! - **Entrées / sorties en octets UTF-8** (`Read-Request`, `Write-Reply`). Les accents
//!   (noms des certificats, chemins) arrivent intacts. Avec un processus sans console
//!   (`CREATE_NO_WINDOW`), changer `[Console]::OutputEncoding` ne suffit pas : PowerShell
//!   écrit dans l'ancienne page de code et « Bänziger » devient « B□nziger ».
//! - **Variables d'environnement de PowerShell 7 retirées**. Lancé depuis pwsh 7, Rusty
//!   Seal transmettrait son `PSModulePath` à PowerShell 5.1, qui risquerait de charger
//!   des modules incompatibles.
//! - **Sortie d'erreur capturée**. Les messages de progression de PowerShell (CLIXML) ne
//!   s'affichent jamais dans le terminal du mode `sign` / `verify`.
//! - La requête passe par l'entrée standard, jamais par la ligne de commande (visible
//!   des autres processus) ni par un fichier temporaire.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::io::Write;
use std::process::Stdio;

/// Fonctions d'échange ajoutées en tête de chaque script :
/// `$req = Read-Request` puis `Write-Reply $objet`.
const IO: &str = r#"
function Read-Request {
  $in = [Console]::OpenStandardInput()
  $ms = New-Object System.IO.MemoryStream
  $in.CopyTo($ms)
  $text = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
  if ($text.Trim()) { return $text | ConvertFrom-Json }
  return $null
}
function Write-Reply($obj, $depth = 4) {
  $json = ConvertTo-Json -InputObject $obj -Compress -Depth $depth
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  $out = [Console]::OpenStandardOutput()
  $out.Write($bytes, 0, $bytes.Length)
  $out.Flush()
}
"#;

/// Exécute `script` avec `request` (JSON) sur l'entrée standard ; renvoie la réponse
/// (texte UTF-8), ou la sortie d'erreur si le script n'a rien répondu.
pub fn run(script: &str, request: &str) -> Result<String, String> {
    // -EncodedCommand (UTF-16LE en base64) : pas de souci de guillemets dans le script.
    let full = format!("{IO}\n{script}");
    let utf16: Vec<u8> = full.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut child = crate::proc::command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &B64.encode(utf16)])
        .env_remove("PSModulePath")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("PowerShell : {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if stdout.is_empty() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    /// Les accents font l'aller-retour intacts (requête lue puis renvoyée telle quelle).
    #[test]
    fn utf8_round_trip() {
        let reply = super::run("$r = Read-Request; Write-Reply @{ name = $r.name }", r#"{"name":"Alec Bänziger, Zürich"}"#).unwrap();
        assert_eq!(reply, r#"{"name":"Alec Bänziger, Zürich"}"#);
    }
}
