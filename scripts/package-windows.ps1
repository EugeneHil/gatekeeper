param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Tag,
    [Parameter(Mandatory)][string]$Destination
)

$ErrorActionPreference = 'Stop'
if ($Tag -notmatch '^v\d+\.\d+\.\d+$') { throw "Invalid release tag: $Tag" }

$name = "gatekeeper-$Tag-windows-amd64"
$staging = Join-Path $Destination 'staging'
New-Item -ItemType Directory -Path $staging | Out-Null
Copy-Item "$Source/build/windows-release/gatekeeper.exe" "$staging/$name.exe"
Copy-Item "$Source/config.example.json" "$staging/config.example.json"
Copy-Item "$Source/docs/runbooks/pilot.md" "$staging/PILOT.md"
Copy-Item "$Source/docs/runbooks/release.md" "$staging/RELEASE.md"

$archive = "$Destination/$name.zip"
Compress-Archive -Path "$staging/*" -DestinationPath $archive
$hash = (Get-FileHash $archive -Algorithm SHA256).Hash
"$hash  $name.zip" | Out-File "$Destination/SHA256SUMS" -Encoding ascii
Write-Host "$hash  $name.zip"
python "$PSScriptRoot/verify_windows_package.py" $archive --source $Source | Write-Host
if ($LASTEXITCODE -ne 0) { throw "Package verification failed: $archive" }
return $archive
