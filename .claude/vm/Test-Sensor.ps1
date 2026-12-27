# 센서 발화 테스트: 게스트에서 무해 명령을 실행하고 (1) 센서 로그의 로컬 룰 매칭,
# (2) 서버 /api/detections 반영을 대조한다.
#
#   .\.claude\vm\Test-Sensor.ps1                 # 기본: certutil -encode → PAW-R-0043
#   .\.claude\vm\Test-Sensor.ps1 -Command '...'  # 임의 발화 명령(무해한 것만)
#
# 주의: vssadmin/net stop 류 파괴적 명령은 쓰지 않는다(게스트가 실제로 망가진다). 서버 탐지는
# 수집 등급·배치 주기(1초) 때문에 몇 초 걸릴 수 있어 WaitSeconds 동안 폴링한다.

[CmdletBinding()]
param(
    [string]$Target = 'stella',
    [string]$Command = '',
    [string]$ExpectRuleId = 'PAW-R-0043',
    [int]$WaitSeconds = 20,
    [int]$LogTail = 40
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PawVm.psm1') -Force

$t = Get-PawVmTarget -Target $Target
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

# ---- 0. 기준 시점: 서버의 현재 탐지 건수 ----
$baselineCount = -1
try { $baselineCount = @(Get-PawServerApi -Path /api/detections).Count } catch {
    Write-Warning "서버에 못 붙음 — 서버 대조는 생략: $($_.Exception.Message)"
}

# ---- 1. 발화 ----
if ([string]::IsNullOrWhiteSpace($Command)) {
    # 기본: certutil -encode (PAW-R-0043, 무해)
    $Command = @"
New-Item -ItemType Directory -Path '$($t.StagingDir)' -Force | Out-Null
Set-Content -Path '$($t.StagingDir)\paw-test-$stamp.txt' -Value 'pawprint detonation test'
certutil -encode '$($t.StagingDir)\paw-test-$stamp.txt' '$($t.StagingDir)\paw-test-$stamp.b64'
"@
}
Write-Host "[$Target] 발화 명령 실행..." -ForegroundColor Cyan
$out = Invoke-PawVm -Target $Target -Command $Command
$out | ForEach-Object { Write-Host "  $_" }

# ---- 2. 센서 로그에서 로컬 룰 매칭 확인 ----
Start-Sleep -Seconds 3
$log = Invoke-PawVm -Target $Target -ScriptBlock {
    param($dataDir, $tail)
    $p = Join-Path $dataDir 'pawprint-sensor.log'
    if (Test-Path $p) { Get-Content $p -Tail $tail } else { "(로그 없음: $p)" }
} -ArgumentList $t.DataDir, $LogTail

Write-Host "`n--- pawprint-sensor.log (끝 $LogTail 줄) ---"
$log | ForEach-Object { Write-Host "  $_" }

$localHit = @($log | Where-Object { $_ -match [regex]::Escape($ExpectRuleId) })
if ($localHit.Count -gt 0) {
    Write-Host "`n로컬 룰 $ExpectRuleId 매칭 확인:" -ForegroundColor Green
    $localHit | ForEach-Object { Write-Host "  $_" }
} else {
    Write-Warning "로그 끝 $LogTail 줄에서 $ExpectRuleId 를 찾지 못했다(룰이 tag 가 아니거나 로그 더 위에 있을 수 있음)."
}

# ---- 3. 서버 탐지 폴링 ----
if ($baselineCount -ge 0) {
    Write-Host "`n서버 탐지 대조(${WaitSeconds}초 폴링)..." -ForegroundColor Cyan
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    $newOnes = @()
    while ((Get-Date) -lt $deadline) {
        try {
            $all = @(Get-PawServerApi -Path /api/detections)
            if ($all.Count -gt $baselineCount) { $newOnes = $all | Select-Object -First ($all.Count - $baselineCount); break }
        } catch { }
        Start-Sleep -Seconds 2
    }
    if (@($newOnes).Count -gt 0) {
        Write-Host "새 탐지 $(@($newOnes).Count)건:" -ForegroundColor Green
        $newOnes | Format-List | Out-String | Write-Host
    } else {
        Write-Warning "폴링 동안 새 서버 탐지 없음(서버 룰 미대상이거나 업로드 지연일 수 있음)."
    }
}
