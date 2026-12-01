//! Accès aux clés externes par PowerShell (Windows) : liste du magasin, vérification,
//! signature. Un seul processus par opération : pour un lot de fichiers, le PIN du jeton
//! n'est demandé qu'une fois. Lancement et échange JSON : `crate::ps`.

use super::{Availability, KeyProfile, KeySource, Reason, StoreCert};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Deserialize;

/// Fonctions communes : magasin de certificats, certificat demandé et sa clé privée.
///
/// Le magasin est lu par l'API .NET `X509Store`, pas par le lecteur `Cert:` de
/// PowerShell. Ce lecteur dépend d'un module chargé au premier usage ; s'il ne se charge
/// pas (« Préparation des modules à la première utilisation » interrompue, autre
/// PowerShell lancé en même temps), la recherche échouait en silence : « certificat
/// introuvable » alors que la carte est branchée et le certificat bien dans Windows.
const COMMON: &str = r#"
$ErrorActionPreference = 'Stop'
$req = Read-Request
function Fail($code, $detail) { throw ("RSEAL:" + $code + ":" + $detail) }
# Certificats « Personnel » : de l'utilisateur d'abord, puis de l'ordinateur.
function Get-StoreCerts {
  $all = @()
  foreach ($loc in 'CurrentUser', 'LocalMachine') {
    $s = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', $loc)
    try { $s.Open('ReadOnly, OpenExistingOnly'); $all += @($s.Certificates) } catch {} finally { $s.Close() }
  }
  return $all
}
function Get-SigningCert($req) {
  if ($req.source -eq 'store') {
    $all = Get-StoreCerts
    $c = $all | Where-Object { $_.Thumbprint -eq $req.thumbprint } | Select-Object -First 1
    # Détail pour le journal : combien de certificats avec clé privée Windows montre.
    if (-not $c) { Fail 'NOT_FOUND' ($req.thumbprint + ' ; ' + @($all | Where-Object { $_.HasPrivateKey }).Count + ' certificat(s) avec clé privée visibles') }
    return $c
  }
  if (-not (Test-Path -LiteralPath $req.pfx)) { Fail 'NO_FILE' $req.pfx }
  $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
  try { return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($req.pfx, [string]$req.password, $flags) }
  catch { Fail 'BAD_PASSWORD' $_.Exception.Message }
}
function Get-SigningKey($c) {
  if (-not $c.HasPrivateKey) { Fail 'NO_KEY' '' }
  try {
    $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
    if (-not $k) { $k = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($c) }
  } catch { Fail 'NO_KEY' $_.Exception.Message }
  if (-not $k) { Fail 'NO_KEY' '' }
  return $k
}
function Out-Error($e) {
  $m = $e.Exception.Message
  if ($m -like 'RSEAL:*') { $p = $m.Split(':', 3); return @{ ok = $false; code = $p[1]; detail = $p[2] } }
  return @{ ok = $false; code = 'OTHER'; detail = $m }
}
"#;

const LIST: &str = r#"
$out = @(Get-StoreCerts | Where-Object { $_.HasPrivateKey } | ForEach-Object {
  $cs = $false
  foreach ($x in $_.Extensions) {
    if ($x -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
      foreach ($o in $x.EnhancedKeyUsages) { if ($o.Value -eq '1.3.6.1.5.5.7.3.3') { $cs = $true } }
    }
  }
  $alg = ''
  try {
    $oid = $_.PublicKey.Oid.Value
    if ($oid -eq '1.2.840.113549.1.1.1') { $alg = 'RSA ' + $_.PublicKey.Key.KeySize }
    elseif ($oid -eq '1.2.840.10045.2.1') { $e = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($_); $alg = 'ECDSA P-' + $e.KeySize }
    else { $alg = $_.PublicKey.Oid.FriendlyName }
  } catch {}
  @{ thumbprint = $_.Thumbprint; subject = $_.Subject; issuer = $_.Issuer; not_after = $_.NotAfter.ToUniversalTime().ToString('o'); code_signing = $cs; algorithm = $alg }
})
Write-Reply $out 3
"#;

const CHECK: &str = r#"
try {
  $c = Get-SigningCert $req
  if ($c.NotAfter -lt (Get-Date)) { Fail 'EXPIRED' $c.NotAfter.ToString('o') }
  $k = Get-SigningKey $c
  $out = @{ ok = $true; cert = [Convert]::ToBase64String($c.RawData); subject = $c.Subject; not_after = $c.NotAfter.ToUniversalTime().ToString('o') }
} catch { $out = Out-Error $_ }
Write-Reply $out
"#;

/// Signature d'un lot : Authenticode (avec horodatage si possible) ou octets bruts (`.sig`).
const SIGN: &str = r#"
# Deux passes, résultats dans l'ordre des fichiers :
# 1. PowerShell signe chaque programme ; un fichier ne compte comme signé que si Windows y
#    relit une signature dont le signataire est le certificat choisi (« UnknownError » ne
#    le prouve pas : avec une clé sur carte, Set-AuthenticodeSignature échoue souvent sans
#    rien écrire) ;
# 2. les programmes restants sont signés par UN SEUL appel à signtool (outil de Microsoft,
#    compatible avec les cartes) : le PIN n'est demandé qu'une fois pour tout le lot.
function Embedded($path) { try { return [System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($path).GetCertHashString() } catch { return '' } }
# Get-AuthenticodeSignature dépend du module de sécurité de PowerShell : s'il ne se charge
# pas, la signature déjà relue par .NET (Embedded) reste valable, sans détail d'horodatage.
function Read-Signature($path) { try { return Get-AuthenticodeSignature -LiteralPath $path } catch { return $null } }
function Signed($path, $c) {
  if ((Embedded $path) -eq $c.Thumbprint) { return $true }
  $v = Read-Signature $path
  return ($v -and $v.SignerCertificate -and $v.SignerCertificate.Thumbprint -eq $c.Thumbprint)
}
function Done($path, $via) {
  $v = Read-Signature $path
  return @{ path = $path; ok = $true; timestamped = [bool]($v -and $v.TimeStamperCertificate); status = $(if ($v) { [string]$v.Status } else { '' }); via = $via }
}
try {
  $c = Get-SigningCert $req
  $k = $null
  $items = @($req.items)
  $results = New-Object object[] $items.Count
  $notes = @{}
  $pending = @()
  for ($i = 0; $i -lt $items.Count; $i++) {
    $it = $items[$i]
    try {
      if ($it.kind -eq 'authenticode' -and $req.prefer_signtool) {
        # Clé du magasin (carte, jeton) : directement signtool, un seul PIN pour le lot.
        $pending += $i
      } elseif ($it.kind -eq 'authenticode') {
        if ($req.timestamp) {
          try { $null = Set-AuthenticodeSignature -LiteralPath $it.path -Certificate $c -HashAlgorithm SHA256 -TimestampServer $req.timestamp } catch { $notes[$i] = $_.Exception.Message }
        }
        if (-not (Signed $it.path $c)) {
          try { $r = Set-AuthenticodeSignature -LiteralPath $it.path -Certificate $c -HashAlgorithm SHA256; $notes[$i] = ([string]$r.Status + ' ' + $r.StatusMessage) } catch { $notes[$i] = $_.Exception.Message }
        }
        if (Signed $it.path $c) { $results[$i] = Done $it.path 'powershell' } else { $pending += $i }
      } else {
        if (-not $k) { $k = Get-SigningKey $c }
        $bytes = [Convert]::FromBase64String($it.data)
        if ($k -is [System.Security.Cryptography.RSA]) {
          $sig = $k.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } elseif ($k.KeySize -eq 384) {
          $sig = $k.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA384)
        } else {
          $sig = $k.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        }
        $results[$i] = @{ path = $it.path; ok = $true; sig = [Convert]::ToBase64String($sig) }
      }
    } catch { $e = Out-Error $_; $results[$i] = @{ path = $it.path; ok = $false; detail = ($e.code + ' ' + $e.detail) } }
  }
  # Passe 2 : tous les programmes restants en un seul appel à signtool.
  $toolOut = ''
  if ($pending.Count -gt 0 -and $req.signtool) {
    $a = @('sign', '/fd', 'SHA256')
    if ($req.source -eq 'store') { $a += @('/sha1', $c.Thumbprint) } else { $a += @('/f', $req.pfx, '/p', [string]$req.password) }
    if ($req.timestamp) { $a += @('/tr', $req.timestamp, '/td', 'SHA256') }
    $a += @($pending | ForEach-Object { $items[$_].path })
    $toolOut = (& $req.signtool @a 2>&1 | Out-String).Trim()
    # Causes liées au PIN (codes de la carte à puce), traduites par l'interface.
    if ($toolOut -match '0x8010006E|0x800704C7') { $toolOut = 'PIN_CANCELLED ' + $toolOut }
    elseif ($toolOut -match '0x8010006C') { $toolOut = 'PIN_BLOCKED ' + $toolOut }
    elseif ($toolOut -match '0x8010006B') { $toolOut = 'PIN_WRONG ' + $toolOut }
  }
  foreach ($i in $pending) {
    $it = $items[$i]
    if (Signed $it.path $c) { $results[$i] = Done $it.path 'signtool' }
    else {
      $tool = if ($req.signtool) { $toolOut } else { 'SIGNTOOL_MISSING' }
      if ($tool -like 'PIN_*') { $detail = $tool } else { $detail = ('NOT_SIGNED ' + $notes[$i] + ' ' + $tool).Trim() }
      $results[$i] = @{ path = $it.path; ok = $false; detail = $detail }
    }
  }
  $out = @{ ok = $true; results = @($results) }
} catch { $out = Out-Error $_ }
Write-Reply $out 4
"#;

/// Lance PowerShell avec les fonctions communes et `script` (requête JSON en entrée).
fn run(script: &str, request: &serde_json::Value) -> Result<String, String> {
    crate::ps::run(&format!("{COMMON}\n{script}"), &request.to_string())
}

fn source_request(profile: &KeyProfile, password: &str) -> serde_json::Value {
    match &profile.source {
        KeySource::WindowsStore { thumbprint } => serde_json::json!({ "source": "store", "thumbprint": thumbprint }),
        KeySource::PfxFile { path } => serde_json::json!({ "source": "pfx", "pfx": path, "password": password }),
    }
}

pub fn list_store() -> Result<Vec<StoreCert>, String> {
    let text = run(LIST, &serde_json::json!({}))?;
    let mut certs: Vec<StoreCert> = serde_json::from_str(&text).map_err(|e| format!("{e} : {text}"))?;
    certs.sort_by(|a, b| b.code_signing.cmp(&a.code_signing).then(a.subject.cmp(&b.subject)));
    Ok(certs)
}

#[derive(Deserialize)]
struct CheckReply {
    ok: bool,
    #[serde(default)]
    cert: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    not_after: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    detail: String,
}

pub fn check(profile: &KeyProfile, password: &str) -> Availability {
    let reply = run(CHECK, &source_request(profile, password)).and_then(|t| serde_json::from_str::<CheckReply>(&t).map_err(|e| format!("{e} : {t}")));
    match reply {
        Ok(r) if r.ok => match B64.decode(&r.cert) {
            Ok(cert_der) => Availability::Ready { cert_der, subject: r.subject, not_after: r.not_after },
            Err(e) => Availability::Unavailable { reason: Reason::Other, detail: e.to_string() },
        },
        Ok(r) => {
            log::warn!("Clé « {} » indisponible : {} {}", profile.name, r.code, r.detail);
            Availability::Unavailable { reason: Reason::from_code(&r.code), detail: r.detail }
        }
        Err(e) => {
            log::warn!("Clé « {} » : vérification impossible : {e}", profile.name);
            Availability::Unavailable { reason: Reason::Other, detail: e }
        }
    }
}

/// Élément d'un lot à signer.
pub enum Item {
    /// Signature Authenticode intégrée au fichier.
    Authenticode(std::path::PathBuf),
    /// Octets à signer (message canonique d'un `.sig`).
    Data(std::path::PathBuf, Vec<u8>),
}

/// Résultat d'un élément.
#[derive(Debug, Deserialize)]
pub struct ItemResult {
    pub ok: bool,
    #[serde(default)]
    pub sig: String,
    #[serde(default)]
    pub timestamped: bool,
    #[serde(default)]
    pub detail: String,
}

#[derive(Deserialize)]
struct SignReply {
    ok: bool,
    #[serde(default)]
    results: Vec<ItemResult>,
    #[serde(default)]
    code: String,
    #[serde(default)]
    detail: String,
}

/// Signe le lot ; erreur globale (clé absente…) ou un résultat par élément, dans l'ordre.
pub fn sign(profile: &KeyProfile, password: &str, items: &[Item]) -> Result<Vec<ItemResult>, (Reason, String)> {
    let mut req = source_request(profile, password);
    req["timestamp"] = serde_json::json!(profile.timestamp_url.trim());
    // signtool (kit de développement de Windows) : repli quand la signature PowerShell
    // n'aboutit pas (clés sur carte).
    let signtool = super::find_signtool();
    // Clé du magasin (carte, jeton, SimplySign) : signtool d'abord. PowerShell échoue souvent
    // avec une carte, et chaque essai pourrait redemander le PIN. Un PFX reste signé par
    // PowerShell (son mot de passe ne passe pas en argument de signtool).
    req["prefer_signtool"] = serde_json::json!(signtool.is_some() && !profile.needs_password());
    req["signtool"] = serde_json::json!(signtool.map(|p| p.display().to_string()));
    req["items"] = items
        .iter()
        .map(|it| match it {
            Item::Authenticode(p) => serde_json::json!({ "kind": "authenticode", "path": p }),
            Item::Data(p, bytes) => serde_json::json!({ "kind": "data", "path": p, "data": B64.encode(bytes) }),
        })
        .collect();
    let text = run(SIGN, &req).map_err(|e| (Reason::Other, e))?;
    let reply: SignReply = serde_json::from_str(&text).map_err(|e| (Reason::Other, format!("{e} : {text}")))?;
    if !reply.ok {
        return Err((Reason::from_code(&reply.code), reply.detail));
    }
    // ConvertTo-Json écrit un tableau d'un seul élément comme un objet : géré par serde
    // seulement si c'est bien un tableau, d'où `@()` dans le script.
    if reply.results.len() != items.len() {
        return Err((Reason::Other, format!("{} / {}", reply.results.len(), items.len())));
    }
    Ok(reply.results)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Certificat de test créé dans le magasin, utilisé, puis supprimé : lancé à la main
    /// (`cargo test -- --ignored store_round_trip`), il modifie le magasin de l'utilisateur.
    #[test]
    #[ignore]
    fn store_round_trip() {
        let mk = r#"$c = New-SelfSignedCertificate -Subject 'CN=Rusty Seal test' -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072; $c.Thumbprint"#;
        let out = crate::proc::command("powershell").args(["-NoProfile", "-Command", mk]).output().unwrap();
        let thumb = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert_eq!(thumb.len(), 40, "{thumb}");
        let profile = KeyProfile::new("t".into(), KeySource::WindowsStore { thumbprint: thumb.clone() }, String::new());
        let listed = list_store().unwrap();
        assert!(listed.iter().any(|c| c.thumbprint == thumb && c.code_signing));
        let Availability::Ready { cert_der, .. } = check(&profile, "") else { panic!("clé indisponible") };
        assert_eq!(super::super::algorithm_of(&cert_der).as_deref(), Some("RSA 3072"));
        let dir = std::env::temp_dir().join(format!("rseal_ps_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("a.ps1");
        std::fs::write(&script, "Write-Output 1\r\n").unwrap();
        let mut p = profile.clone();
        p.timestamp_url.clear();
        let r = sign(&p, "", &[Item::Authenticode(script.clone()), Item::Data(dir.join("x.bin"), b"message".to_vec())]).unwrap();
        assert!(r[0].ok, "{}", r[0].detail);
        assert!(std::fs::read_to_string(&script).unwrap().contains("SIG # Begin signature block"));
        assert!(r[1].ok && !r[1].sig.is_empty(), "{}", r[1].detail);
        // Signature brute vérifiée avec la clé publique du certificat (comme un `.sig`).
        {
            use x509_parser::prelude::*;
            let (_, x) = X509Certificate::from_der(&cert_der).unwrap();
            let sig = B64.decode(&r[1].sig).unwrap();
            let pk = ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PKCS1_2048_8192_SHA256, x.public_key().subject_public_key.data.as_ref());
            assert!(pk.verify(b"message", &sig).is_ok());
        }
        let del = format!(r"Remove-Item -LiteralPath 'Cert:\CurrentUser\My\{thumb}'");
        crate::proc::command("powershell").args(["-NoProfile", "-Command", &del]).output().unwrap();
        let _ = std::fs::remove_dir_all(dir);
        let gone = Availability::Unavailable { reason: Reason::NotFound, detail: String::new() };
        assert!(matches!(check(&profile, ""), Availability::Unavailable { reason: Reason::NotFound, .. }), "{gone:?}");
    }
}
