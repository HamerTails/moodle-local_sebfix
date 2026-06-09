<#
  verificator-agent.ps1 — agent d'attestation SEB (couche anti-tricheur "outil public").

  Ce qu'il fait, en boucle :
   1. hash les binaires SEB installés  -> détecte SEBPatch (les fichiers patchés
      ne matchent plus la baseline / sont dans la blocklist serveur).
   2. détection INDÉPENDANTE de VM / session distante -> car SEBPatch désactive
      le détecteur VM *de SEB*, mais pas celui-ci.
   3. POST le tout sur local/sebfix/attest.php ; le SERVEUR tranche (clean/tampered).

  Portée assumée : bloque le crack public (patch-seb.exe) et les VM grand public
  (VMware/VirtualBox/Hyper-V/QEMU). Un attaquant qui réécrit tout à la main ou
  utilise un hyperviseur furtif n'est PAS l'objectif (hors scope, assumé).

  Déploiement BYOD : tâche planifiée au logon + répétition toutes les N secondes.
  Auth : ici login formulaire (test). En prod, remplacer par token Web Service
  par étudiant ou session SSO.
#>
param(
  [string]$Moodle   = "http://localhost:8080",
  [string]$User     = "admin",
  [string]$Pass     = "Adminpass123!",
  [int]   $Interval = 15,
  [string]$SebDir   = "C:\Program Files\SafeExamBrowser\Application",
  [switch]$Once,
  # MODÈLE A : invoqué par le handler sebverify:// avec l'URL complète en argument.
  [string]$Protocol = ""
)

$ErrorActionPreference = "SilentlyContinue"
$Files = @(
  "SafeExamBrowser.Client.exe","SafeExamBrowser.exe","SafeExamBrowser.Monitoring.dll",
  "SafeExamBrowser.Configuration.dll","SafeExamBrowser.UserInterface.Desktop.dll",
  "SafeExamBrowser.WindowsApi.dll"
)

function Get-SebVersion {
  # FileVersion = build complet "3.10.1.864" (matche la baseline serveur).
  # ProductVersion vaut "3.10.1 (x64)" -> ne matcherait pas.
  $exe = Join-Path $SebDir "SafeExamBrowser.exe"
  if (Test-Path $exe) {
    $fv = (Get-Item $exe).VersionInfo.FileVersion
    if ($fv) { return ($fv.Trim()) }
  }
  return "unknown"
}

function Get-Hashes {
  $h = @{}
  foreach ($f in $Files) {
    $p = Join-Path $SebDir $f
    if (Test-Path $p) { $h[$f] = (Get-FileHash -Algorithm SHA256 -Path $p).Hash.ToLower() }
  }
  return $h
}

function Test-VM {
  # Objectif : détecter que CET OS tourne DANS une VM — PAS qu'un logiciel de VM
  # est installé sur l'hôte. Donc on n'utilise NI les services côté hôte (vmci,
  # vmnet), NI les MAC OUI (les adaptateurs vmnet/host-only portent ces OUI sur
  # l'HÔTE aussi), NI HypervisorPresent (vrai sur tout Win10/11 avec WSL2/VBS).
  $reasons = @()
  $cs   = Get-CimInstance Win32_ComputerSystem
  $bios = Get-CimInstance Win32_BIOS
  # Identité hardware VIRTUELLE vue par l'invité : un vrai PC montre son OEM
  # (Dell/HP/ASUS…), une VM montre l'éditeur de l'hyperviseur.
  $hay  = "$($cs.Manufacturer) $($cs.Model) $($bios.Manufacturer) $($bios.SMBIOSBIOSVersion) $($bios.SerialNumber)"
  foreach ($p in 'VMware, Inc.','VMware Virtual','VirtualBox','innotek','QEMU','KVM','Xen','Parallels','Bochs','Virtual Machine','VMware-','VBOX') {
    if ($hay -match [regex]::Escape($p)) { $reasons += $p }
  }
  # Outils INVITÉ uniquement (ne tournent que DANS une VM, jamais sur l'hôte).
  foreach ($svc in 'vmtoolsd','VBoxService','VBoxGuest','qemu-ga','prl_tools','xenevtchn') {
    if (Get-Service -Name $svc) { $reasons += "guesttool:$svc" }
  }
  return ($reasons | Select-Object -Unique)
}

function Test-Remote {
  # Session RDP / déportée (un examen "à distance" sur la machine d'un complice).
  if ($env:SESSIONNAME -and $env:SESSIONNAME -notlike "Console") { return $env:SESSIONNAME }
  if ((Get-Process -Name rdpclip,mstsc -ErrorAction SilentlyContinue)) { return "rdp_proc" }
  return $null
}

function Get-Env {
  $vm = Test-VM; $remote = Test-Remote
  return @{
    vm            = [bool]($vm.Count -gt 0)
    vm_reason     = ($vm -join ",")
    remote        = [bool]($remote)
    remote_reason = "$remote"
  }
}

# ===================================================================
#  MODÈLE A — déclenché au clic via sebverify://check?nonce=..&base=..
#  Pas de login Moodle : le nonce autorise une attestation. One-shot.
# ===================================================================
if ($Protocol) {
  # sebverify://check?nonce=XXX&cmid=1&base=http%3A%2F%2F...
  $q = @{}
  if ($Protocol -match '\?(.+)$') {
    foreach ($kv in ($Matches[1] -split '&')) {
      $p = $kv -split '=', 2
      if ($p.Count -eq 2) { $q[$p[0]] = [uri]::UnescapeDataString($p[1]) }
    }
  }
  $nonce = $q['nonce']; $base = $q['base']
  if (-not $nonce -or -not $base) { exit 2 }
  $payload = @{
    sebversion = Get-SebVersion
    machineid  = (Get-CimInstance Win32_ComputerSystemProduct).UUID
    hashes     = Get-Hashes
    env        = Get-Env
  } | ConvertTo-Json -Depth 5 -Compress
  try {
    $r = Invoke-WebRequest -Uri "$base/local/sebfix/attest_nonce.php?nonce=$nonce" -Method Post `
          -ContentType "application/json" -Body $payload -UseBasicParsing
    $v = ($r.Content | ConvertFrom-Json).verdict
    Write-Host "verificator: verdict=$v"
  } catch {
    Write-Host "verificator: POST failed -> $($_.Exception.Message)"
    exit 3
  }
  exit 0
}

# --- Session Moodle (login formulaire) — mode B / test (agent en fond) ---
$page = Invoke-WebRequest -Uri "$Moodle/login/index.php" -SessionVariable S -UseBasicParsing
$lt   = ([regex]'name="logintoken"\s+value="([^"]+)"').Match($page.Content).Groups[1].Value
$null = Invoke-WebRequest -Uri "$Moodle/login/index.php" -WebSession $S -Method Post -UseBasicParsing -Body @{ username=$User; password=$Pass; logintoken=$lt }
$my   = Invoke-WebRequest -Uri "$Moodle/my/" -WebSession $S -UseBasicParsing
$sk   = ([regex]'"sesskey":"([^"]+)"').Match($my.Content).Groups[1].Value

function Send-Attestation {
  $vm     = Test-VM
  $remote = Test-Remote
  $payload = @{
    sebversion = Get-SebVersion
    machineid  = (Get-CimInstance Win32_ComputerSystemProduct).UUID
    hashes     = Get-Hashes
    env        = @{
      vm            = [bool]($vm.Count -gt 0)
      vm_reason     = ($vm -join ",")
      remote        = [bool]($remote)
      remote_reason = "$remote"
    }
  } | ConvertTo-Json -Depth 5 -Compress
  $r = Invoke-WebRequest -Uri "$Moodle/local/sebfix/attest.php?sesskey=$sk" -WebSession $S -Method Post `
        -ContentType "application/json" -Body $payload -UseBasicParsing
  $v = ($r.Content | ConvertFrom-Json).verdict
  Write-Host ("[{0}] verdict={1} (vm={2} remote={3})" -f (Get-Date -Format HH:mm:ss), $v, ($vm -join "|"), $remote)
}

do { Send-Attestation; if (-not $Once) { Start-Sleep -Seconds $Interval } } while (-not $Once)
