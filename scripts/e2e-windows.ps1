# End-to-end test on a real (throw-away) Windows machine, e.g. a GitHub Actions runner.
# It installs Steadfast, checks filtering and tamper resistance, then uninstalls.
# DO NOT run this on your own PC: it changes DNS, firewall and services.
param([string]$Exe = ".\dist\steadfast.exe")
$ErrorActionPreference = 'Stop'
$env:STEADFAST_NONINTERACTIVE = '1'
$failures = @()
function Check($name, [scriptblock]$test) {
    try {
        $ok = & $test
        if ($ok) { Write-Host "PASS  $name" -ForegroundColor Green }
        else { Write-Host "FAIL  $name" -ForegroundColor Red; $script:failures += $name }
    } catch {
        Write-Host "FAIL  $name : $_" -ForegroundColor Red; $script:failures += $name
    }
}
function Api($path) { Invoke-RestMethod -Uri "http://127.0.0.1:8484/api/$path" -TimeoutSec 10 }
function WaitHealthy($seconds) {
    for ($i = 0; $i -lt $seconds; $i++) {
        try { if ((Api 'health').status -eq 'ok') { return $true } } catch { }
        Start-Sleep 1
    }
    return $false
}
function ShowLogs {
    # The data folder is SYSTEM-only; on this throw-away VM, take ownership to read the logs.
    takeown /F "$env:ProgramData\Steadfast" /A /R /D Y *> $null
    icacls "$env:ProgramData\Steadfast" /grant "*S-1-5-32-544:(OI)(CI)R" /T *> $null
    Write-Host "-- filter log"; Get-Content "$env:ProgramData\Steadfast\service-filter.log" -Tail 60 -ErrorAction SilentlyContinue
    Write-Host "-- guard log"; Get-Content "$env:ProgramData\Steadfast\service-guard.log" -Tail 30 -ErrorAction SilentlyContinue
}
function A($name) {
    try { (Resolve-DnsName $name -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.Type -eq 'A' } | Select-Object -First 1).IPAddress }
    catch { "error: $_" }
}

$Exe = (Resolve-Path $Exe).Path
Write-Host "== version"; & $Exe version

Write-Host "== install"
& $Exe install
Check "dashboard answers" { WaitHealthy 60 }
Check "filter service running" { (Get-Service SteadfastFilter).Status -eq 'Running' }
Check "guard service running" { (Get-Service SteadfastGuard).Status -eq 'Running' }
Get-Service Steadfast* | Format-Table -AutoSize | Out-String | Write-Host
if (-not (WaitHealthy 1)) { ShowLogs }
Start-Sleep 5
Clear-DnsClientCache

Write-Host "== filtering through the system resolver"
Check "pornhub.com blocked"   { (A 'pornhub.com') -eq '0.0.0.0' }
Check "xvideos.com blocked"   { (A 'www.xvideos.com') -eq '0.0.0.0' }
Check "keyword blocked"       { (A 'some-porn-site-e2e.net') -eq '0.0.0.0' }
Check "dns.google blocked"    { (A 'dns.google') -eq '0.0.0.0' }
Check "example.com resolves"  { $ip = A 'example.com'; Write-Host "      example.com -> $ip"; $ip -match '^\d+\.\d+\.\d+\.\d+$' -and $ip -ne '0.0.0.0' }
Check "github.com resolves"   { $ip = A 'github.com'; $ip -match '^\d+\.\d+\.\d+\.\d+$' -and $ip -ne '0.0.0.0' }
Check "Google SafeSearch CNAME" {
    $r = Resolve-DnsName www.google.com -Type A -DnsOnly
    ($r | Where-Object { $_.Type -eq 'CNAME' }).NameHost -contains 'forcesafesearch.google.com'
}
Check "plain DNS to 8.8.8.8 is blocked" {
    try { Resolve-DnsName example.com -Server 8.8.8.8 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null; $false } catch { $true }
}

Write-Host "== system settings"
Check "adapter DNS is 127.0.0.1" {
    $s = Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 }
    $s | Format-Table -AutoSize | Out-String | Write-Host
    ($s | Where-Object { $_.ServerAddresses -notcontains '127.0.0.1' }).Count -eq 0
}
Check "firewall rules present" {
    $rules = Get-NetFirewallRule -DisplayName 'Steadfast-*' -ErrorAction SilentlyContinue
    $rules | Select-Object DisplayName, Enabled, Action | Format-Table | Out-String | Write-Host
    $rules.Count -ge 5
}
Check "Chrome DoH policy off" { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome').DnsOverHttpsMode -eq 'off' }
Check "Windows DoH prohibited" { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient').DoHPolicy -eq 1 }
Check "repair tasks present" { (schtasks /Query /TN 'Steadfast\Repair' 2>$null) -and $LASTEXITCODE -eq 0 }

Write-Host "== tamper resistance"
Check "admin cannot stop the service" { sc.exe stop SteadfastFilter | Out-Host; $LASTEXITCODE -ne 0 }
Check "admin cannot delete the service" { sc.exe delete SteadfastFilter | Out-Host; $LASTEXITCODE -ne 0 }
Check "admin cannot disable the service" { sc.exe config SteadfastFilter start= disabled | Out-Host; $LASTEXITCODE -ne 0 }
Check "killed filter comes back" {
    Get-Process steadfast -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 3
    WaitHealthy 60
}
Check "DNS change is undone" {
    # Pick an adapter that actually has DNS settings (the one the filter manages).
    $idx = (Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses -contains '127.0.0.1' } | Select-Object -First 1).InterfaceIndex
    Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses 8.8.8.8
    Write-Host "      set interface $idx to 8.8.8.8"
    Start-Sleep 20
    $now = (Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses
    Write-Host "      after 20 s: $now"
    $now -contains '127.0.0.1'
}
Check "deleted firewall rule is restored" {
    Remove-NetFirewallRule -DisplayName 'Steadfast-Block-DNS-over-TLS'
    Start-Sleep 20
    [bool](Get-NetFirewallRule -DisplayName 'Steadfast-Block-DNS-over-TLS' -ErrorAction SilentlyContinue)
}
Check "tamper events recorded" { $t = Api 'tamper'; $t | ForEach-Object { Write-Host "      $_" }; @($t).Count -ge 1 }

Write-Host "== lock rules"
Check "loosening is refused once locked" {
    $h = @{ 'X-Steadfast' = '1' }
    Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8484/api/partner -Headers $h -ContentType 'application/json' -Body '{"name":"CI","password":"e2e-partner-password"}' | Out-Null
    Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8484/api/setup/finish -Headers $h -ContentType 'application/json' -Body '{}' | Out-Null
    $cfg = Api 'config'
    $cfg.categories = @($cfg.categories | Where-Object { $_ -ne 'pornography' })
    try {
        Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8484/api/config -Headers $h -ContentType 'application/json' -Body ($cfg | ConvertTo-Json -Depth 10) | Out-Null
        $false
    } catch { $true }
}
Check "uninstall is refused while locked" { & $Exe uninstall | Out-Host; $LASTEXITCODE -ne 0 }

Write-Host "== unlock and uninstall"
Check "wrong partner password refused" {
    try { Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8484/api/unlock/partner -Headers @{ 'X-Steadfast' = '1' } -ContentType 'application/json' -Body '{"password":"nope"}' | Out-Null; $false } catch { $true }
}
Check "partner password unlocks" {
    (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8484/api/unlock/partner -Headers @{ 'X-Steadfast' = '1' } -ContentType 'application/json' -Body '{"password":"e2e-partner-password"}').ok
}
Write-Host "-- service log before uninstall"
ShowLogs
Check "uninstall succeeds when unlocked" { & $Exe uninstall | Out-Host; $LASTEXITCODE -eq 0 }
Start-Sleep 15
Check "services removed" { -not (Get-Service SteadfastFilter, SteadfastGuard -ErrorAction SilentlyContinue) }
Check "firewall rules removed" { -not (Get-NetFirewallRule -DisplayName 'Steadfast-*' -ErrorAction SilentlyContinue) }
Check "policies removed" { -not (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' -Name DnsOverHttpsMode -ErrorAction SilentlyContinue) }
Check "DNS back to automatic" {
    (Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses -contains '127.0.0.1' }).Count -eq 0
}
Check "internet works after uninstall" { Clear-DnsClientCache; $ip = A 'example.com'; $ip -match '^\d+\.\d+\.\d+\.\d+$' }
Check "files removed" { -not (Test-Path "$env:ProgramFiles\Steadfast\steadfast.exe") }


Write-Host ""
if ($failures.Count) {
    Write-Host "$($failures.Count) check(s) failed: $($failures -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host "All checks passed." -ForegroundColor Green
