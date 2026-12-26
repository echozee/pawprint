# Go 서버를 Ubuntu VM 에 배포한다 (HANDOFF §3.2 재배포 패턴).
#
#   .\.claude\vm\Deploy-Server.ps1          # 소스+rules scp → 서버에서 go build
#   .\.claude\vm\Deploy-Server.ps1 -Check   # 배포 없이 상태만(journalctl·API)
#
# sudo 는 비대화형으로 불가 → 빌드까지 끝낸 뒤 사용자가 실제 터미널에서 실행할
# 마지막 한 줄(redeploy.sh)을 출력한다. ssh 키 인증 전제(HANDOFF §3.2).

[CmdletBinding()]
param(
    [string]$Target = 'server',
    [switch]$Check
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PawVm.psm1') -Force

$t = Get-PawVmTarget -Target $Target
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent

function Show-ServerStatus {
    Write-Host "`n=== 서버 상태 ===" -ForegroundColor Cyan
    try {
        Invoke-PawSsh -Target $Target -Command 'journalctl -u pawprint -n 15 --no-pager' |
            ForEach-Object { Write-Host "  $_" }
    } catch { Write-Warning $_.Exception.Message }
    try {
        $rules = Get-PawServerApi -Path /api/rules
        Write-Host ("`n/api/rules: {0}건" -f @($rules).Count)
        $hosts = Get-PawServerApi -Path /api/hosts
        Write-Host ("/api/hosts: {0}건" -f @($hosts).Count)
    } catch { Write-Warning $_.Exception.Message }
}

if ($Check) { Show-ServerStatus; return }

# ---- 1. VM 전원 + ssh ----
Start-PawVm -Target $Target -Wait

# ---- 2. 소스·룰 업로드 ----
Write-Host '소스 업로드(server/ → ~/pawprint-src, rules/ → ~/pawprint/rules)...' -ForegroundColor Cyan
Invoke-PawSsh -Target $Target -Command "mkdir -p $($t.SrcDir) $($t.RunDir)/rules" | Out-Null
Copy-PawSshFile -Target $Target -Path (Join-Path $repo 'server\*') -Destination "$($t.SrcDir)/" -Recurse
Copy-PawSshFile -Target $Target -Path (Join-Path $repo 'rules\*.yaml') -Destination "$($t.RunDir)/rules/"

# ---- 3. 서버 쪽 빌드 ----
Write-Host '서버에서 go build...' -ForegroundColor Cyan
$build = Invoke-PawSsh -Target $Target -Command "cd $($t.SrcDir) && CGO_ENABLED=0 go build -o $($t.RunDir)/pawprint.new ./cmd/pawprint && sha256sum $($t.RunDir)/pawprint.new"
$build | ForEach-Object { Write-Host "  $_" }

# ---- 4. sudo 교체는 사용자 몫 ----
Write-Host "`n빌드 완료. 교체·재기동은 사용자가 실제 터미널에서 실행:" -ForegroundColor Yellow
Write-Host "  ssh -t $($t.SshUser)@$($t.Address) `"sudo bash ~/pawprint/redeploy.sh`"" -ForegroundColor Yellow

Show-ServerStatus
