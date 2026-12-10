# Runs on a GitHub-hosted Windows runner (windows-nested-probe.yml): installs
# the Warren desktop app, connects it, and measures a warren-proxy beside it,
# on the app's own exit and on another one, then while the app switches exits
# under a live proxy. Prints one PROBE line per verdict; exits 1 when one fails.
# The log is public: it names no exit address and no wallet address.
#
# Env: WARREN_PROBE_MNEMONIC (a beta wallet, never printed), APP_INSTALLER,
# PROXY_EXE, SAME (the app's exit, a country code), OTHER (another one).
$ErrorActionPreference = 'Stop'
$failed = 0
function Say($m) { Write-Host ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString('HH:mm:ss'), $m) }
function Verdict($ok, $m) {
  if ($ok) { Say "PROBE ok   $m" } else { Say "PROBE FAIL $m"; $script:failed++ }
}

$work = Join-Path $env:RUNNER_TEMP 'nested'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$wallet = Join-Path $work 'wallet.mnemonic'
[IO.File]::WriteAllText($wallet, $env:WARREN_PROBE_MNEMONIC.Trim())

$runnerIp = curl.exe -s -m 10 https://api.ipify.org
Say "installing $(Split-Path $env:APP_INSTALLER -Leaf)"
$inst = Start-Process -FilePath $env:APP_INSTALLER -ArgumentList '/S' -PassThru
if (-not $inst.WaitForExit(300000)) { throw 'installer still running after 300 s' }
$cli = Get-ChildItem 'C:\Program Files\Warren*\resources\*.exe' |
  Where-Object { $_.Name -match '^warren(-beta)?\.exe$' } | Select-Object -First 1
if (-not $cli) { Get-ChildItem 'C:\Program Files\Warren*' -Recurse -Filter *.exe | ForEach-Object { Say "found $($_.FullName)" }; throw 'no app CLI' }
$W = $cli.FullName
Say "CLI $W; services: $((Get-Service '*warren*' | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ' ')"
# Every app CLI call is bounded: a call that hangs is named in the log.
function App {
  $j = Start-Job -ArgumentList $W, $args -ScriptBlock { param($w, $a) & $w @a 2>&1 | Out-String }
  if (Wait-Job $j -Timeout 60) { Receive-Job $j; Remove-Job $j; return }
  Stop-Job $j; Remove-Job $j
  Say "app CLI call hung 60 s: $($args -join ' ')"
  "HUNG"
}
Start-Sleep 5
$login = Start-Job -ArgumentList $W, $wallet -ScriptBlock { param($w, $f) Get-Content $f | & $w account login 2>&1 | Out-Null }
if (-not (Wait-Job $login -Timeout 60)) { Stop-Job $login; Say 'account login hung 60 s' }
Remove-Job $login -Force
Verdict ((App account get) -match 'Address') 'app account logged in'
App lan set allow | Out-Null
App relay set multihop off | Out-Null

function AppConnect($cc) {
  App relay set location $cc | Out-Null
  App connect | Out-Null
  for ($i = 0; $i -lt 60; $i++) {
    $s = App status
    if ($s -eq 'HUNG') { return 'NOT connected: status hung' }
    if ($s -match '^Connected') { return $s.Split("`n")[0].Trim() }
    Start-Sleep 1
  }
  return "NOT connected: $((App status).Split("`n")[0])"
}

$pass = -join ([Security.Cryptography.RandomNumberGenerator]::GetBytes(32) | ForEach-Object { $_.ToString('x2') })
$passFile = Join-Path $work 'pass'
[IO.File]::WriteAllText($passFile, $pass)

function ProxyStart($label, $exits, $base) {
  $log = Join-Path $work "$label.log"
  $psi = New-Object Diagnostics.ProcessStartInfo $env:PROXY_EXE
  $psi.UseShellExecute = $false
  $psi.RedirectStandardError = $true
  $psi.RedirectStandardOutput = $true
  $psi.EnvironmentVariables['WARREN_MNEMONIC_FILE'] = $wallet
  $psi.EnvironmentVariables['WARREN_PROXY_PASSWORD_FILE'] = $passFile
  $psi.EnvironmentVariables['WARREN_SOCKS_LISTEN'] = "127.0.0.1:$base"
  $psi.EnvironmentVariables['WARREN_HTTP_LISTEN'] = "127.0.0.1:$($base + 1)"
  $psi.EnvironmentVariables['WARREN_HEALTH_LISTEN'] = "127.0.0.1:$($base + 2)"
  $psi.EnvironmentVariables['WARREN_EXITS'] = $exits
  $psi.EnvironmentVariables['WARREN_CIRCUIT'] = 'single'
  $p = [Diagnostics.Process]::Start($psi)
  Register-ObjectEvent $p ErrorDataReceived -MessageData $log -Action { if ($EventArgs.Data) { Add-Content $Event.MessageData $EventArgs.Data } } | Out-Null
  Register-ObjectEvent $p OutputDataReceived -MessageData $log -Action { if ($EventArgs.Data) { Add-Content $Event.MessageData $EventArgs.Data } } | Out-Null
  $p.BeginErrorReadLine(); $p.BeginOutputReadLine()
  $t0 = Get-Date
  for ($i = 0; $i -lt 60; $i++) {
    $h = curl.exe -s -m 2 "http://127.0.0.1:$($base + 2)/healthz"
    if ($h -eq 'ok') { return @{ p = $p; healthy = ((Get-Date) - $t0).TotalSeconds; log = $log; base = $base } }
    if ($p.HasExited) { break }
    Start-Sleep 1
  }
  return @{ p = $p; healthy = -1; log = $log; base = $base }
}
function ProxyStop($px) { if (-not $px.p.HasExited) { $px.p.Kill() }; Start-Sleep 1 }
function Through($px, $url, $max) {
  curl.exe -s -o NUL -m $max -U "warren:$pass" --socks5-hostname "127.0.0.1:$($px.base)" -w '%{exitcode} %{size_download} %{time_total} %{speed_download}' $url
}

# cell: start a proxy toward $exits, check it comes up, egresses through an
# exit and carries. Returns its egress address, which is never printed.
function Cell($label, $exits, $base) {
  $px = ProxyStart $label $exits $base
  if ($px.healthy -lt 0) {
    Verdict $false "$label healthy (not within 60 s; log tail: $((Get-Content $px.log -Tail 3) -join ' | '))"
    ProxyStop $px; return ''
  }
  Verdict ($px.healthy -le 10) ("$label healthy in {0:N1} s" -f $px.healthy)
  $ip = curl.exe -s -m 15 -U "warren:$pass" --socks5-hostname "127.0.0.1:$base" https://api.ipify.org
  Verdict (($ip -match '^\d+\.\d+\.\d+\.\d+$') -and ($ip -ne $runnerIp)) "$label egresses through an exit (an IPv4 that is not the runner's)"
  $speeds = @()
  for ($i = 1; $i -le 3; $i++) {
    $r = (Through $px 'https://speed.cloudflare.com/__down?bytes=10000000' 60).Split(' ')
    $speeds += ('{0:N2}' -f ([double]$r[3] / 1MB))
    if ($r[0] -ne '0' -or $r[1] -ne '10000000') { Verdict $false "$label download $i exit=$($r[0]) bytes=$($r[1])" }
  }
  Say "$label 10 MB downloads, MB/s: $($speeds -join ' ')"
  ProxyStop $px
  return $ip
}

Say "relay list: $((App relay list) -split "`n" | Where-Object { $_ -match '^\S' } | Select-Object -First 12 | ForEach-Object { $_.Trim() } | Join-String -Separator '; ')"

$aloneIp = Cell 'alone-same' $env:SAME 41000
Say "app: $(AppConnect $env:SAME)"
Get-NetAdapter | Where-Object { $_.InterfaceDescription -match 'Wintun|Warren' -or $_.Name -match 'Warren' } |
  ForEach-Object { Say "adapter $($_.Name) [$($_.InterfaceDescription)] ifIndex $($_.ifIndex) $($_.Status) mtu $((Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).NlMtu)" }
$sameIp = Cell 'nested-same' $env:SAME 41010
$otherIp = Cell 'nested-other' $env:OTHER 41020
Verdict (($sameIp -ne '') -and ($sameIp -eq $aloneIp)) 'nested-same egresses where alone-same did'
Verdict (($otherIp -ne '') -and ($otherIp -ne $sameIp)) 'nested-other egresses elsewhere than nested-same'

# live: a proxy on OTHER stays up while the app moves onto OTHER and back.
$px = ProxyStart 'live' $env:OTHER 41030
Verdict ($px.healthy -ge 0) ("live healthy in {0:N1} s" -f $px.healthy)
$probeJob = Start-Job -ArgumentList $px.base, $pass -ScriptBlock {
  param($base, $pass)
  $ok = 0; $ko = 0
  for ($i = 0; $i -lt 45; $i++) {
    $c = curl.exe -s -o NUL -m 5 -U "warren:$pass" --socks5-hostname "127.0.0.1:$base" -w '%{exitcode}' https://www.cloudflare.com/cdn-cgi/trace
    if ($c -eq '0') { $ok++ } else { $ko++ }
    Start-Sleep 1
  }
  "$ok $ko"
}
Start-Sleep 8; Say "app -> ${env:OTHER}: $(AppConnect $env:OTHER)"
Start-Sleep 12; Say "app -> ${env:SAME}: $(AppConnect $env:SAME)"
$res = (Receive-Job -Wait $probeJob).Split(' ')
Verdict ([int]$res[1] -le 4) "live probes while the app switched exits: ok=$($res[0]) failed=$($res[1])"
$redials = (Select-String -Path $px.log -Pattern 'tunnel up' | Measure-Object).Count
Say "live: 'tunnel up' lines in its log: $redials"
ProxyStop $px

App disconnect | Out-Null
App account logout | Out-Null
Get-ChildItem $work -Filter *.log | ForEach-Object {
  Say "---- $($_.Name)"
  Get-Content $_.FullName -Tail 15 | Where-Object { $_ -notmatch 'account ' } | ForEach-Object { "   $_" }
}
Remove-Item $wallet -Force
if ($failed -gt 0) { Say "$failed probe(s) failed"; exit 1 }
Say 'all probes ok'
