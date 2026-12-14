# Builds steadfast.exe (x64) and steadfast-arm64.exe into .\dist
#   powershell -ExecutionPolicy Bypass -File .\build.ps1 [-Version 1.0.0]
param([string]$Version = "dev")
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

New-Item -ItemType Directory -Force dist | Out-Null
$ldflags = "-s -w -X steadfast/internal/service.Version=$Version"
$targets = @(
    @{ Arch = 'amd64'; Out = 'dist/steadfast.exe' },
    @{ Arch = 'arm64'; Out = 'dist/steadfast-arm64.exe' }
)
$oldOS, $oldArch = $env:GOOS, $env:GOARCH
try {
    foreach ($t in $targets) {
        $env:GOOS = 'windows'; $env:GOARCH = $t.Arch
        Write-Host "building $($t.Out) ($($t.Arch), version $Version)"
        go build -trimpath -ldflags $ldflags -o $t.Out .
        if ($LASTEXITCODE -ne 0) { throw "go build failed for $($t.Arch)" }
    }
} finally {
    $env:GOOS, $env:GOARCH = $oldOS, $oldArch
}

Get-ChildItem dist/*.exe | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
} | Set-Content -Encoding ascii dist/SHA256SUMS.txt
Get-Content dist/SHA256SUMS.txt
