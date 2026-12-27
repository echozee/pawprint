# 1회 설정: 세 타깃(stella·win10·server) 접속 준비를 한 번에 한다.
#
# 실행법(사용자): 프로젝트 루트의 **setup-vm.cmd 더블클릭** — 그게 전부.
#   (UAC 승인 1회 → 타깃별 계정 입력. 비밀번호는 이 창에서만 입력되고 대화 기록에 안 남는다)
#   하나만 다시 하려면: setup-vm.cmd stella  /  setup-vm.cmd server
#
# 하는 일:
#   공통   TrustedHosts 에 Windows 타깃 IP 등록(관리자 필요 → 스스로 승격)
#   stella 게스트 관리자 자격증명 + VMware 암호화 VM 암호(-vp) → DPAPI 저장
#   win10  게스트 관리자 자격증명 → DPAPI 저장(IP 미정이면 연결 테스트만 생략)
#   server ssh 키 없으면 생성(ed25519) → 서버에 공개키 등록(최초 1회 비밀번호 입력) → 키 인증 확인
# 저장 위치(리포 밖): %LOCALAPPDATA%\Pawprint\<target>.cred.xml / <target>.vmpass.xml (DPAPI)

[CmdletBinding()]
param(
    # 비우면 전체. "stella,win10" 또는 stella win10 처럼 일부만도 가능.
    [string[]]$Target = @(),
    [switch]$TrustedHostsOnly,
    [switch]$SkipTest
)

$ErrorActionPreference = 'Stop'
# cmd 경유 시 "a,b" 한 덩어리로 들어오므로 쉼표 분리
$Target = @($Target | ForEach-Object { $_ -split ',' } | Where-Object { $_ })

# ---- 0. 관리자 승격(TrustedHosts 에 필요). 승격 창에서 전체 절차가 이어진다 ----
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'TrustedHosts 설정에 관리자 권한이 필요해 관리자 창을 새로 띄웁니다. UAC 를 승인하세요.' -ForegroundColor Yellow
    $argv = @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Target.Count -gt 0) { $argv += @('-Target', ($Target -join ',')) }
    if ($TrustedHostsOnly) { $argv += '-TrustedHostsOnly' }
    if ($SkipTest) { $argv += '-SkipTest' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argv
    return
}

Import-Module (Join-Path $PSScriptRoot 'PawVm.psm1') -Force
$cfg = Get-PawVmConfig
if ($Target.Count -eq 0) { $Target = @($cfg.Targets.Keys | Sort-Object) }
$summary = [ordered]@{}

function Test-PortQuick([string]$Address, [int]$Port) {
    if ([string]::IsNullOrWhiteSpace($Address)) { return $false }
    $client = New-Object Net.Sockets.TcpClient
    try {
        $null = $client.BeginConnect($Address, $Port, $null, $null).AsyncWaitHandle.WaitOne(2000)
        return $client.Connected
    } catch { return $false } finally { $client.Close() }
}

# ---- 1. TrustedHosts: 워크그룹 WinRM 은 호스트가 대상 IP 를 신뢰해야 한다 ----
$addresses = @($cfg.Targets.Values | Where-Object { $_.Kind -eq 'windows' -and $_.Address } |
               ForEach-Object { $_.Address })
if ((Get-Service WinRM).Status -ne 'Running') { Start-Service WinRM }
$current = (Get-Item WSMan:\localhost\Client\TrustedHosts).Value
$missing = @($addresses | Where-Object { $current -notlike "*$_*" })
if ($missing.Count -gt 0) {
    $new = (@($current -split ',' | Where-Object { $_ }) + $missing) -join ','
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value $new -Force
    Write-Host "TrustedHosts 갱신: $new" -ForegroundColor Green
} else {
    Write-Host "TrustedHosts OK: $current" -ForegroundColor Green
}
if ($TrustedHostsOnly) { Read-Host '끝. Enter 를 누르면 닫힙니다'; return }

$credDir = Get-PawVmCredDir

foreach ($name in $Target) {
    $t = Get-PawVmTarget -Target $name
    Write-Host "`n================ [$name] $($t.DisplayName) ================" -ForegroundColor Cyan

    if ($t.Kind -eq 'windows') {
        # ---- 게스트 관리자 자격증명(DPAPI) ----
        $credPath = Join-Path $credDir "$name.cred.xml"
        if (Test-Path $credPath) {
            Write-Host "자격증명 이미 있음: $credPath (다시 입력하면 덮어씀, Esc/취소면 유지)"
        }
        $cred = Get-Credential -Message "[$name] 게스트 관리자 계정 (예: Administrator 또는 PC이름\계정)"
        if ($null -ne $cred) {
            $cred | Export-Clixml -Path $credPath
            Write-Host "저장됨: $credPath" -ForegroundColor Green
        } elseif (-not (Test-Path $credPath)) {
            Write-Warning "[$name] 자격증명 입력이 취소되어 저장된 것이 없다."
            $summary[$name] = '자격증명 없음(취소)'
            continue
        }

        # ---- 암호화 VM 이면 vmrun -vp 암호 ----
        $vmpassPath = Join-Path $credDir "$name.vmpass.xml"
        if ($t.Encrypted -and -not (Test-Path $vmpassPath)) {
            $vp = Read-Host -AsSecureString -Prompt "[$name] VMware VM 암호화 암호(VM 켤 때 묻는 그 암호)"
            $vp | Export-Clixml -Path $vmpassPath
            Write-Host "저장됨: $vmpassPath" -ForegroundColor Green
        }

        # ---- 연결 테스트 ----
        if ($SkipTest) { $summary[$name] = '저장됨(테스트 생략)'; continue }
        if ([string]::IsNullOrWhiteSpace($t.Address)) {
            Write-Host "IP 가 아직 설정에 없어 연결 테스트는 생략(부팅 후 Initialize-PawVmConfig -Force 로 기입)." -ForegroundColor Yellow
            $summary[$name] = '저장됨(IP 미정)'
        } elseif (-not (Test-PortQuick $t.Address 5985)) {
            # VM 이 켜져 있으면 게스트 복붙 없이 vmrun(VMware Tools)으로 WinRM 설정을 밀어넣어 실행한다
            $state = 'Unknown'
            try { $state = (Get-PawVmState -Target $name).State } catch { Write-Verbose $_.Exception.Message }
            if ($state -eq 'Running') {
                Write-Host 'WinRM(5985) 미개방 — VMware Tools 로 게스트에 WinRM 설정을 자동 설치한다...' -ForegroundColor Yellow
                try {
                    Install-PawGuestWinRM -Target $name
                    $who = Invoke-PawVm -Target $name -ScriptBlock { $env:COMPUTERNAME }
                    Write-Host "WinRM OK → $who" -ForegroundColor Green
                    $summary[$name] = "연결 OK ($who, WinRM 자동 설치)"
                } catch {
                    Write-Warning $_.Exception.Message
                    $summary[$name] = '저장됨(WinRM 자동 설치 실패 — 게스트 관리자 PowerShell 에서 Enable-GuestWinRM.ps1 직접 실행)'
                }
            } else {
                Write-Host "$($t.Address):5985 안 열림 — VM 이 꺼져 있다. 켠 뒤 setup-vm.cmd $name 으로 다시." -ForegroundColor Yellow
                $summary[$name] = '저장됨(VM 꺼짐)'
            }
        } else {
            try {
                $who = Invoke-PawVm -Target $name -ScriptBlock { $env:COMPUTERNAME }
                Write-Host "WinRM OK → $who" -ForegroundColor Green
                $summary[$name] = "연결 OK ($who)"
            } catch {
                Write-Warning $_.Exception.Message
                $summary[$name] = '저장됨(WinRM 실패 — 게스트에서 Enable-GuestWinRM.ps1 실행 필요)'
            }
        }

    } else {
        # ---- Linux: ssh 키 생성·등록 ----
        $dest = "$($t.SshUser)@$($t.Address)"
        $key = Join-Path $env:USERPROFILE '.ssh\id_ed25519'
        if (-not (Test-Path $key)) {
            New-Item -ItemType Directory -Path (Split-Path $key) -Force | Out-Null
            Write-Host 'ssh 키가 없어 새로 만든다(암호 없는 ed25519)...'
            cmd /c "ssh-keygen -t ed25519 -f `"$key`" -N `"`" -q"
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path $key)) { throw 'ssh-keygen 실패' }
            Write-Host "생성됨: $key" -ForegroundColor Green
        } else {
            Write-Host "ssh 키 있음: $key"
        }

        if ($SkipTest) { $summary[$name] = '키 준비됨(테스트 생략)'; continue }
        if (-not (Test-PortQuick $t.Address 22)) {
            Write-Host "$($t.Address):22 안 열림 — 서버 VM 이 꺼져 있다. 켠 뒤 setup-vm.cmd server 로 다시." -ForegroundColor Yellow
            $summary[$name] = '키 준비됨(VM 꺼짐)'
            continue
        }

        # 키 인증 시도 → 실패하면 비밀번호로 공개키 등록
        # (주의: PS5.1 + EAP=Stop 에서 네이티브 stderr 리다이렉트(2>$null)는 NativeCommandError 로
        #  스크립트를 죽이므로 cmd 경유로 돌린다)
        cmd /c "ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new $dest ""echo OK"" >nul 2>&1"
        if ($LASTEXITCODE -eq 0) {
            Write-Host 'ssh 키 인증 OK' -ForegroundColor Green
            $summary[$name] = '연결 OK (키 인증)'
        } else {
            Write-Host "공개키를 서버에 등록한다. $($t.SshUser) 비밀번호를 한 번 입력하세요." -ForegroundColor Yellow
            $pub = (Get-Content "$key.pub" -Raw).Trim()
            & ssh -o StrictHostKeyChecking=accept-new $dest "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '$pub' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
            cmd /c "ssh -o BatchMode=yes -o ConnectTimeout=5 $dest ""echo OK"" >nul 2>&1"
            if ($LASTEXITCODE -eq 0) {
                Write-Host 'ssh 키 등록·인증 OK' -ForegroundColor Green
                $summary[$name] = '연결 OK (키 등록됨)'
            } else {
                Write-Warning '키 등록 후에도 인증 실패 — 비밀번호가 틀렸거나 서버 sshd 설정 확인 필요.'
                $summary[$name] = '키 등록 실패'
            }
        }
    }
}

# ---- 요약 ----
Write-Host "`n================ 요약 ================" -ForegroundColor Cyan
foreach ($k in $summary.Keys) { Write-Host ("  {0,-7} {1}" -f $k, $summary[$k]) }
Write-Host @'

게스트 WinRM 설정은 VM 이 켜져 있으면 위에서 자동으로 밀어넣는다(VMware Tools 경유, 게스트 복붙 불필요).
"VM 꺼짐"으로 끝난 타깃은 VM 을 켠 뒤 setup-vm.cmd <타깃> 을 다시 더블클릭하면 된다.
'@
Read-Host '끝. Enter 를 누르면 닫힙니다'
