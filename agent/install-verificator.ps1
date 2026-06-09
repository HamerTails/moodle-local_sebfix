<#
  install-verificator.ps1 — installe le verificator côté étudiant, SANS admin.
  - copie verificator-agent.ps1 dans %LOCALAPPDATA%\SebVerificator
  - enregistre le protocole sebverify:// (HKCU, donc pas d'élévation)
  Après ça, un clic "Lancer l'examen" sur Moodle déclenche la vérif automatiquement.
  Ne touche PAS à SEB (composant strictement séparé).
#>
$dest = Join-Path $env:LOCALAPPDATA "SebVerificator"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Force (Join-Path $PSScriptRoot "verificator-agent.ps1") (Join-Path $dest "verificator-agent.ps1")

$agent = Join-Path $dest "verificator-agent.ps1"
$cmd = 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $agent + '" -Protocol "%1"'

$key = "HKCU:\Software\Classes\sebverify"
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name "(default)"   -Value "URL:SEB Verify Protocol"
Set-ItemProperty -Path $key -Name "URL Protocol" -Value ""
New-Item -Path "$key\shell\open\command" -Force | Out-Null
Set-ItemProperty -Path "$key\shell\open\command" -Name "(default)" -Value $cmd

Write-Host "Verificator installe pour cet utilisateur."
Write-Host "Protocole sebverify:// -> $agent"
