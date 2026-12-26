# 센서 설치본을 Windows 테스트 VM 에 배포·무인 설치하고 상태를 확인한다.
#
#   .\.claude\vm\Deploy-Sensor.ps1                          # stella 에 installer\PawprintSensorSetup.exe
#   .\.claude\vm\Deploy-Sensor.ps1 -Target win10 -Snapshot  # 설치 전 스냅샷
#   .\.claude\vm\Deploy-Sensor.ps1 -DriverDemandStart       # 새 드라이버 검증 규칙(HANDOFF: demand 로 먼저)
#
# 절차: (스냅샷) → VM 켜기·WinRM 대기 → 설치본 복사 → /S 설치(관리자 토큰, UAC 없음)
#       → 서비스·드라이버 상태, 드라이버 LastInitStep, 센서 로그 꼬리 → 서버 enroll 확인

[CmdletBinding()]
param(
    [string]$Target = 'stella',
    [string]$InstallerPath = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'installer\PawprintSensorSetup.exe'),
    # 설치 전 스냅샷을 찍는다. 커널 드라이버가 새 빌드면 반드시 켠다.
    [switch]$Snapshot,
    # 설치 후 PawDrv 를 demand 시작으로 바꾼다(새 드라이버 검증 규칙, 부팅 루프 방지)
    [switch]$DriverDemandStart,
    [int]$LogTail = 30
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PawVm.psm1') -Force

if (-not (Test-Path $InstallerPath)) { throw "설치본이 없다: $InstallerPath" }
$installer = Get-Item $InstallerPath
Write-Host ("설치본: {0} ({1:N0} bytes, {2})" -f $installer.FullName, $installer.Length, $installer.LastWriteTime)

$t = Get-PawVmTarget -Target $Target

# ---- 0. 스냅샷(요청 시, 전원 상태 무관하게 가능) ----
if ($Snapshot) { New-PawVmSnapshot -Target $Target | Out-Null }

# ---- 1. 전원 + WinRM ----
Start-PawVm -Target $Target -Wait

# ---- 2. 설치본 복사 ----
Invoke-PawVm -Target $Target -ScriptBlock {
    param($dir) New-Item -ItemType Directory -Path $dir -Force | Out-Null
} -ArgumentList $t.StagingDir
Copy-PawVmFile -Target $Target -Path $installer.FullName -Destination $t.StagingDir
Write-Host "복사됨 → $($t.StagingDir)"

# ---- 3. 무인 설치(/S). WinRM 세션은 관리자 토큰이라 UAC 창이 없다 ----
$setupPath = Join-Path $t.StagingDir $installer.Name
$exit = Invoke-PawVm -Target $Target -ScriptBlock {
    param($setup)
    $p = Start-Process -FilePath $setup -ArgumentList '/S' -Wait -PassThru
    $p.ExitCode
} -ArgumentList $setupPath
Write-Host "설치 ExitCode: $exit" -ForegroundColor ($(if ($exit -eq 0) { 'Green' } else { 'Red' }))
if ($exit -ne 0) { throw "설치 실패(ExitCode $exit)" }

# ---- 4. 상태 확인 ----
if ($DriverDemandStart) {
    Invoke-PawVm -Target $Target -ScriptBlock { sc.exe config PawDrv start= demand } | Out-Null
    Write-Host 'PawDrv 시작 유형 → demand (검증 후 auto 로 되돌릴 것)' -ForegroundColor Yellow
}

$report = Invoke-PawVm -Target $Target -ScriptBlock {
    param($dataDir, $tail)
    $r = [ordered]@{}
    foreach ($svc in 'PawDrv', 'PawSensor') {
        $q = sc.exe query $svc 2>&1 | Out-String
        $m = [regex]::Match($q, 'STATE\s+:\s+\d+\s+(\w+)')
        $r[$svc] = if ($m.Success) { $m.Groups[1].Value } else { ($q.Trim() -split "`n")[0] }
    }
    $params = 'HKLM:\SYSTEM\CurrentControlSet\Services\PawDrv\Parameters'
    if (Test-Path $params) {
        $p = Get-ItemProperty $params
        $r['DrvLastInitStep'] = '{0}/{1} status=0x{2:X}' -f $p.LastInitStep, $p.LastInitSubStep, $p.LastInitStatus
    }
    $log = Join-Path $dataDir 'pawprint-sensor.log'
    $r['LogTail'] = if (Test-Path $log) { Get-Content $log -Tail $tail } else { "(로그 없음: $log)" }
    $r
} -ArgumentList $t.DataDir, $LogTail

Write-Host "`n=== 게스트 상태 ===" -ForegroundColor Cyan
Write-Host "PawDrv   : $($report.PawDrv)"
Write-Host "PawSensor: $($report.PawSensor)"
if ($report.Contains('DrvLastInitStep')) { Write-Host "DriverInit: $($report.DrvLastInitStep)" }
Write-Host "--- pawprint-sensor.log (끝 $LogTail 줄) ---"
$report.LogTail | ForEach-Object { Write-Host "  $_" }

# ---- 5. 서버 enroll 확인(서버가 떠 있을 때만) ----
try {
    $hosts = Get-PawServerApi -Path /api/hosts
    Write-Host "`n=== 서버 /api/hosts ===" -ForegroundColor Cyan
    $hosts | Format-Table -AutoSize | Out-String | Write-Host
} catch {
    Write-Warning "서버 확인 생략: $($_.Exception.Message)"
}

Write-Host "`n배포 완료." -ForegroundColor Green
