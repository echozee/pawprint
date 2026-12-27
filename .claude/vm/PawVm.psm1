# Pawprint VM 조작 공용 모듈
#
# 통로 두 가지를 쓴다:
#   - WinRM(PowerShell Remoting): 게스트 안 명령 실행·파일 전송. stdout 을 그대로 받고
#     관리자 토큰으로 돌아 UAC 창이 뜨지 않는다. 게스트가 켜져 있고 네트워크가 살아야 한다.
#   - vmrun: 전원·스냅샷·복구. 네트워크와 무관. 암호화 VM 은 -vp 암호가 필요하다.
#
# 모든 함수는 실패 시 throw 한다(지침: 모든 함수 에러 처리).
# 사용: Import-Module .\.claude\vm\PawVm.psm1 -Force

Set-StrictMode -Version Latest

$script:ConfigPath = Join-Path $PSScriptRoot 'vm-config.psd1'
$script:Config = $null
$script:Sessions = @{}

# ---------------------------------------------------------------- 설정·자격증명

function Initialize-PawVmConfig {
    <#
    .SYNOPSIS vm-config.psd1 을 대화식으로 만든다(없을 때 자동 호출).
    .DESCRIPTION
      IP·VMX 경로는 사람마다 다르고 저장소에 넣을 값이 아니라서, 예시 파일
      vm-config.example.psd1 의 기본값을 보여 주며 하나씩 물어 채운다.
      엔터만 치면 괄호 안 기본값을 쓴다. 비밀값은 여기서 받지 않는다
      (Setup-VmAccess.ps1 이 DPAPI 로 따로 저장한다).
    #>
    [CmdletBinding()]
    param([switch]$Force)

    if ((Test-Path $script:ConfigPath) -and -not $Force) { return $script:ConfigPath }

    $examplePath = Join-Path $PSScriptRoot 'vm-config.example.psd1'
    if (-not (Test-Path $examplePath)) {
        throw "예시 설정이 없다: $examplePath"
    }
    if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) {
        throw "설정 파일이 없다: $script:ConfigPath`n대화형 창에서 Initialize-PawVmConfig 를 실행하거나, $examplePath 를 복사해 채워라."
    }

    $ex = Import-PowerShellDataFile -Path $examplePath

    function Read-PawValue {
        param([string]$Label, [string]$Default, [switch]$AllowEmpty)
        while ($true) {
            $prompt = if ([string]::IsNullOrEmpty($Default)) { "  $Label" } else { "  $Label [$Default]" }
            $v = Read-Host $prompt
            if ([string]::IsNullOrWhiteSpace($v)) { $v = $Default }
            if ($AllowEmpty -or -not [string]::IsNullOrWhiteSpace($v)) { return $v.Trim() }
            Write-Host '    값이 필요하다.' -ForegroundColor Yellow
        }
    }

    Write-Host ''
    Write-Host 'Pawprint VM 설정을 만든다. 엔터는 [기본값] 사용.' -ForegroundColor Cyan
    Write-Host "저장 위치: $script:ConfigPath (저장소에 올라가지 않는다)" -ForegroundColor DarkGray
    Write-Host ''

    $cfg = @{
        DefaultTarget = $ex.DefaultTarget
        VmrunPath     = Read-PawValue -Label 'vmrun.exe 경로' -Default $ex.VmrunPath
        CredDir       = $ex.CredDir
        Targets       = @{}
    }

    foreach ($name in @('stella', 'win10', 'server')) {
        $t = $ex.Targets[$name].Clone()
        Write-Host ''
        Write-Host "[$name] $($t.DisplayName)" -ForegroundColor Cyan
        $allowEmpty = ($name -eq 'win10')   # 두 번째 호스트는 나중에 채워도 된다
        $t['Address'] = Read-PawValue -Label 'IP 주소' -Default '' -AllowEmpty:$allowEmpty
        $t['Vmx']     = Read-PawValue -Label '.vmx 경로' -Default $t.Vmx
        if ($t.Kind -eq 'windows') {
            $enc = Read-PawValue -Label '암호화된 VM 인가? (y/n)' -Default $(if ($t.Encrypted) { 'y' } else { 'n' })
            $t['Encrypted'] = ($enc -match '^[yY]')
        }
        if ($t.Kind -eq 'linux') {
            $t['SshUser'] = Read-PawValue -Label 'ssh 사용자' -Default $t.SshUser
        }
        $cfg.Targets[$name] = $t
    }

    $serverAddr = $cfg.Targets['server'].Address
    $defaultApi = if ([string]::IsNullOrWhiteSpace($serverAddr)) { $ex.ServerApi } else { "http://${serverAddr}:8090" }
    Write-Host ''
    $cfg['ServerApi'] = Read-PawValue -Label '서버 API 주소' -Default $defaultApi

    Write-PawVmConfigFile -Config $cfg -Path $script:ConfigPath
    $script:Config = $null
    Write-Host ''
    Write-Host "만들었다: $script:ConfigPath" -ForegroundColor Green
    return $script:ConfigPath
}

function Write-PawVmConfigFile {
    <#
    .SYNOPSIS 설정 해시테이블을 psd1 로 쓴다(UTF-8 BOM, 작은따옴표 이스케이프).
    #>
    [CmdletBinding()]
    param([hashtable]$Config, [string]$Path)

    $q = { param($v) "'" + ("$v" -replace "'", "''") + "'" }
    $sb = [Text.StringBuilder]::new()
    [void]$sb.AppendLine('# Pawprint VM 접속 설정 — 이 PC 전용(저장소에 넣지 않는다).')
    [void]$sb.AppendLine('# 다시 만들려면: Import-Module .\.claude\vm\PawVm.psm1 -Force; Initialize-PawVmConfig -Force')
    [void]$sb.AppendLine('# 비밀값은 %LOCALAPPDATA%\Pawprint\*.xml (DPAPI) 에 있다.')
    [void]$sb.AppendLine('@{')
    [void]$sb.AppendLine("    DefaultTarget = $(& $q $Config.DefaultTarget)")
    [void]$sb.AppendLine("    VmrunPath     = $(& $q $Config.VmrunPath)")
    [void]$sb.AppendLine("    CredDir       = $(& $q $Config.CredDir)")
    [void]$sb.AppendLine("    ServerApi     = $(& $q $Config.ServerApi)")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('    Targets = @{')
    foreach ($name in ($Config.Targets.Keys | Sort-Object)) {
        $t = $Config.Targets[$name]
        [void]$sb.AppendLine("        $name = @{")
        foreach ($k in ($t.Keys | Sort-Object)) {
            if ($k -eq 'Name') { continue }
            $v = $t[$k]
            $rendered = if ($v -is [bool]) { if ($v) { '$true' } else { '$false' } } else { & $q $v }
            [void]$sb.AppendLine(("            {0,-11} = {1}" -f $k, $rendered))
        }
        [void]$sb.AppendLine('        }')
    }
    [void]$sb.AppendLine('    }')
    [void]$sb.AppendLine('}')

    $dir = Split-Path -Parent $Path
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object Text.UTF8Encoding $true))
}


function Get-PawVmConfig {
    <#
    .SYNOPSIS vm-config.psd1 전체를 돌려준다(한 번만 읽고 캐시).
    #>
    [CmdletBinding()]
    param()

    if ($null -eq $script:Config) {
        if (-not (Test-Path $script:ConfigPath)) {
            # IP·VMX 경로는 PC 마다 달라 저장소에 두지 않는다. 첫 실행에서 물어 만든다.
            Initialize-PawVmConfig | Out-Null
        }
        $script:Config = Import-PowerShellDataFile -Path $script:ConfigPath
    }
    return $script:Config
}

function Get-PawVmTarget {
    <#
    .SYNOPSIS 타깃 이름으로 설정 블록을 돌려준다. Name 을 Target 키로 덧붙인다.
    #>
    [CmdletBinding()]
    param([string]$Target)

    $cfg = Get-PawVmConfig
    if ([string]::IsNullOrWhiteSpace($Target)) { $Target = $cfg.DefaultTarget }

    if (-not $cfg.Targets.ContainsKey($Target)) {
        $known = ($cfg.Targets.Keys | Sort-Object) -join ', '
        throw "모르는 타깃 '$Target'. 가능한 값: $known"
    }

    $t = $cfg.Targets[$Target].Clone()
    $t['Name'] = $Target
    return $t
}

function Get-PawVmCredDir {
    <#
    .SYNOPSIS 자격증명 보관 폴더(없으면 만든다).
    #>
    [CmdletBinding()]
    param()

    $cfg = Get-PawVmConfig
    $dir = [Environment]::ExpandEnvironmentVariables($cfg.CredDir)
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    return $dir
}

function Get-PawVmCredential {
    <#
    .SYNOPSIS 게스트 관리자 자격증명을 DPAPI 파일에서 복호화해 돌려준다.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Target)

    $path = Join-Path (Get-PawVmCredDir) "$Target.cred.xml"
    if (-not (Test-Path $path)) {
        throw "자격증명이 없다: $path`n먼저 실행: .\.claude\vm\Setup-VmAccess.ps1 -Target $Target"
    }

    try {
        return Import-Clixml -Path $path
    } catch {
        throw "자격증명 복호화 실패($path). 저장한 Windows 사용자로 실행 중인지 확인: $($_.Exception.Message)"
    }
}

function Get-PawVmEncryptionPassword {
    <#
    .SYNOPSIS 암호화 VM 의 vmrun -vp 암호를 평문으로 돌려준다(없으면 $null).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Target)

    $path = Join-Path (Get-PawVmCredDir) "$Target.vmpass.xml"
    if (-not (Test-Path $path)) { return $null }

    try {
        $sec = Import-Clixml -Path $path
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try {
            return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    } catch {
        throw "VM 암호 복호화 실패($path): $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------- vmrun

function Invoke-PawVmrun {
    <#
    .SYNOPSIS vmrun 명령 하나를 실행한다. 암호화 VM 이면 -vp 를 자동으로 붙인다.
    .EXAMPLE Invoke-PawVmrun -Target stella -Command listSnapshots
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [Parameter(Mandatory)][string]$Command,
        [string[]]$Arguments = @(),
        # vmx 경로를 인자로 받지 않는 명령(list 등)
        [switch]$NoVmx,
        # 게스트 안 조작 명령(copyFile*/runProgram*/createDirectory* 등): 저장된 자격증명으로 -gu/-gp 추가
        [switch]$GuestAuth
    )

    $cfg = Get-PawVmConfig
    $t = Get-PawVmTarget -Target $Target

    if (-not (Test-Path $cfg.VmrunPath)) {
        throw "vmrun 이 없다: $($cfg.VmrunPath)"
    }
    if (-not $NoVmx -and -not (Test-Path $t.Vmx)) {
        throw "vmx 가 없다: $($t.Vmx)"
    }

    $argv = @('-T', 'ws')
    if ($t.Encrypted) {
        $vp = Get-PawVmEncryptionPassword -Target $t.Name
        if ([string]::IsNullOrEmpty($vp)) {
            throw "$($t.Name) 는 암호화 VM 인데 암호가 저장되어 있지 않다.`n먼저 실행: setup-vm.cmd $($t.Name)"
        }
        $argv += @('-vp', $vp)
    }
    if ($GuestAuth) {
        $cred = Get-PawVmCredential -Target $t.Name
        $argv += @('-gu', $cred.UserName, '-gp', $cred.GetNetworkCredential().Password)
    }
    $argv += $Command
    if (-not $NoVmx) { $argv += $t.Vmx }
    $argv += $Arguments

    $out = & $cfg.VmrunPath @argv 2>&1
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        # 암호가 출력에 섞이지 않도록 명령만 보여준다
        throw "vmrun $Command 실패(exit $code): $($out -join '; ')"
    }
    return $out
}

function Copy-PawVmFileTools {
    <#
    .SYNOPSIS WinRM 없이 VMware Tools 로 호스트↔게스트 파일 복사(게스트 자격증명 필요).
    .EXAMPLE Copy-PawVmFileTools -Target stella -Path .\a.txt -Destination C:\pawprint-staging\a.txt
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Destination,
        [switch]$FromGuest
    )

    if ($FromGuest) {
        Invoke-PawVmrun -Target $Target -Command 'copyFileFromGuestToHost' -GuestAuth `
            -Arguments @($Path, (Join-Path (Resolve-Path (Split-Path $Destination -Parent)) (Split-Path $Destination -Leaf))) | Out-Null
    } else {
        $src = (Resolve-Path $Path).Path
        # 게스트 쪽 폴더 보장(이미 있으면 vmrun 이 에러 → 무시)
        $dir = Split-Path $Destination -Parent
        try {
            Invoke-PawVmrun -Target $Target -Command 'createDirectoryInGuest' -GuestAuth -Arguments @($dir) | Out-Null
        } catch {
            if ($_.Exception.Message -notmatch 'already exists|이미 있습니다') { Write-Verbose $_.Exception.Message }
        }
        Invoke-PawVmrun -Target $Target -Command 'copyFileFromHostToGuest' -GuestAuth -Arguments @($src, $Destination) | Out-Null
    }
}

function Invoke-PawVmTools {
    <#
    .SYNOPSIS WinRM 없이 VMware Tools 로 게스트 안 PowerShell 명령을 실행하고 출력을 돌려받는다.
              (게스트 안 로그 파일로 리다이렉트 → copyFileFromGuestToHost 로 회수)
    .EXAMPLE Invoke-PawVmTools -Target stella -Command 'sc.exe query PawDrv'
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [Parameter(Mandatory)][string]$Command,
        [int]$TimeoutHintSeconds = 120
    )

    $t = Get-PawVmTarget -Target $Target
    $guestLog = Join-Path $t.StagingDir ('paw-tools-{0}.log' -f (Get-Date -Format 'HHmmssfff'))
    $wrapped = "& { $Command } *> '$guestLog'"

    try {
        Invoke-PawVmrun -Target $Target -Command 'createDirectoryInGuest' -GuestAuth -Arguments @($t.StagingDir) | Out-Null
    } catch {
        if ($_.Exception.Message -notmatch 'already exists|이미 있습니다') { Write-Verbose $_.Exception.Message }
    }
    Invoke-PawVmrun -Target $Target -Command 'runProgramInGuest' -GuestAuth -Arguments @(
        'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $wrapped
    ) | Out-Null

    $local = Join-Path $env:TEMP ('paw-tools-' + [IO.Path]::GetRandomFileName() + '.log')
    try {
        Invoke-PawVmrun -Target $Target -Command 'copyFileFromGuestToHost' -GuestAuth -Arguments @($guestLog, $local) | Out-Null
        return Get-Content $local
    } finally {
        Remove-Item $local -ErrorAction SilentlyContinue
        try { Invoke-PawVmrun -Target $Target -Command 'deleteFileInGuest' -GuestAuth -Arguments @($guestLog) | Out-Null } catch { }
    }
}

function Install-PawGuestWinRM {
    <#
    .SYNOPSIS Enable-GuestWinRM.ps1 을 vmrun 으로 게스트에 복사·실행해 WinRM 을 켠다.
              게스트에 들어가 복붙할 필요가 없다. VM 이 켜져 있고 자격증명이 저장돼 있어야 한다.
    .EXAMPLE Install-PawGuestWinRM -Target stella
    #>
    [CmdletBinding()]
    param([string]$Target)

    $t = Get-PawVmTarget -Target $Target
    if ($t.Kind -ne 'windows') { throw "$($t.Name) 는 Windows 타깃이 아니다." }
    if ((Get-PawVmState -Target $t.Name).State -ne 'Running') {
        throw "$($t.Name) 이 꺼져 있다. 먼저: Start-PawVm -Target $($t.Name)"
    }

    $script = Join-Path $PSScriptRoot 'Enable-GuestWinRM.ps1'
    $dest = Join-Path $t.StagingDir 'Enable-GuestWinRM.ps1'
    Write-Host "[$($t.Name)] Enable-GuestWinRM.ps1 게스트로 복사..." -ForegroundColor Cyan
    Copy-PawVmFileTools -Target $t.Name -Path $script -Destination $dest

    Write-Host "[$($t.Name)] 게스트에서 실행(수십 초 걸릴 수 있음)..." -ForegroundColor Cyan
    $out = Invoke-PawVmTools -Target $t.Name -Command "& '$dest'"
    $out | ForEach-Object { Write-Host "  $_" }

    if (Test-Path Function:\Wait-PawVmPort) {
        Wait-PawVmPort -Target $t.Name -Port 5985 -TimeoutSeconds 60 | Out-Null
    }
    Write-Host "[$($t.Name)] WinRM 설정 완료" -ForegroundColor Green
}

function Get-PawVmState {
    <#
    .SYNOPSIS 타깃이 실행 중인지(Running/Stopped) 돌려준다.
    #>
    [CmdletBinding()]
    param([string]$Target)

    $t = Get-PawVmTarget -Target $Target
    $running = Invoke-PawVmrun -Target $t.Name -Command 'list' -NoVmx
    $isRunning = @($running | Where-Object { $_ -and $_.Trim() -eq $t.Vmx }).Count -gt 0
    return [pscustomobject]@{
        Target  = $t.Name
        Vmx     = $t.Vmx
        State   = if ($isRunning) { 'Running' } else { 'Stopped' }
        Address = $t.Address
    }
}

function Start-PawVm {
    <#
    .SYNOPSIS VM 을 켠다(이미 켜져 있으면 아무것도 안 한다). -Wait 면 WinRM 응답까지 기다린다.
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        # 'nogui' 는 창 없이, 'gui' 는 콘솔 창과 함께(드라이버 BSOD 확인에 유용)
        [ValidateSet('gui', 'nogui')][string]$Mode = 'gui',
        [switch]$Wait,
        [int]$TimeoutSeconds = 300
    )

    $t = Get-PawVmTarget -Target $Target
    if ((Get-PawVmState -Target $t.Name).State -eq 'Running') {
        Write-Host "[$($t.Name)] 이미 실행 중"
    } else {
        Invoke-PawVmrun -Target $t.Name -Command 'start' -Arguments @($Mode) | Out-Null
        Write-Host "[$($t.Name)] 전원 켜기 요청됨($Mode)"
    }

    if ($Wait) {
        if ($t.Kind -eq 'windows') {
            Wait-PawVmReady -Target $t.Name -TimeoutSeconds $TimeoutSeconds
        } else {
            Wait-PawVmPort -Target $t.Name -Port 22 -TimeoutSeconds $TimeoutSeconds
        }
    }
}

function Stop-PawVm {
    <#
    .SYNOPSIS VM 을 끈다. 기본은 게스트 OS 정상 종료(soft).
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [ValidateSet('soft', 'hard')][string]$Mode = 'soft'
    )

    $t = Get-PawVmTarget -Target $Target
    if ((Get-PawVmState -Target $t.Name).State -eq 'Stopped') {
        Write-Host "[$($t.Name)] 이미 꺼져 있음"
        return
    }
    Invoke-PawVmrun -Target $t.Name -Command 'stop' -Arguments @($Mode) | Out-Null
    if ($script:Sessions.ContainsKey($t.Name)) {
        Remove-PSSession -Session $script:Sessions[$t.Name] -ErrorAction SilentlyContinue
        $script:Sessions.Remove($t.Name)
    }
    Write-Host "[$($t.Name)] 전원 끔($Mode)"
}

function Get-PawVmSnapshot {
    [CmdletBinding()]
    param([string]$Target)
    return Invoke-PawVmrun -Target $Target -Command 'listSnapshots'
}

function New-PawVmSnapshot {
    <#
    .SYNOPSIS 스냅샷을 만든다. 커널 드라이버 새 빌드 설치 전에는 반드시 찍는다.
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [string]$Name = ('pawprint-' + (Get-Date -Format 'yyyyMMdd-HHmm'))
    )

    Invoke-PawVmrun -Target $Target -Command 'snapshot' -Arguments @($Name) | Out-Null
    Write-Host "[$Target] 스냅샷 생성: $Name"
    return $Name
}

function Restore-PawVmSnapshot {
    <#
    .SYNOPSIS 스냅샷으로 되돌린다. 되돌린 뒤 VM 은 꺼진 상태가 되므로 -Start 로 다시 켤 수 있다.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [string]$Target,
        [switch]$Start
    )

    $t = Get-PawVmTarget -Target $Target
    Invoke-PawVmrun -Target $t.Name -Command 'revertToSnapshot' -Arguments @($Name) | Out-Null
    if ($script:Sessions.ContainsKey($t.Name)) {
        Remove-PSSession -Session $script:Sessions[$t.Name] -ErrorAction SilentlyContinue
        $script:Sessions.Remove($t.Name)
    }
    Write-Host "[$($t.Name)] 스냅샷 복구: $Name"
    if ($Start) { Start-PawVm -Target $t.Name -Wait }
}

# ------------------------------------------------------------- WinRM 세션·실행

function Wait-PawVmPort {
    <#
    .SYNOPSIS 타깃의 TCP 포트가 열릴 때까지 기다린다.
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [Parameter(Mandatory)][int]$Port,
        [int]$TimeoutSeconds = 300
    )

    $t = Get-PawVmTarget -Target $Target
    if ([string]::IsNullOrWhiteSpace($t.Address)) {
        throw "$($t.Name) 의 Address 가 비어 있다. Initialize-PawVmConfig -Force 로 다시 입력해라."
    }

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $client = New-Object Net.Sockets.TcpClient
        try {
            $null = $client.BeginConnect($t.Address, $Port, $null, $null).AsyncWaitHandle.WaitOne(2000)
            if ($client.Connected) {
                Write-Host "[$($t.Name)] $($t.Address):$Port 열림"
                return $true
            }
        } catch {
            # 아직 안 떴다 — 계속 기다린다
        } finally {
            $client.Close()
        }
        Start-Sleep -Seconds 3
    }
    throw "[$($t.Name)] $($t.Address):$Port 가 ${TimeoutSeconds}초 안에 열리지 않았다."
}

function Wait-PawVmReady {
    <#
    .SYNOPSIS WinRM 으로 실제 명령이 돌 때까지 기다린다(포트 + 인증 둘 다 확인).
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [int]$TimeoutSeconds = 300
    )

    $t = Get-PawVmTarget -Target $Target
    Wait-PawVmPort -Target $t.Name -Port 5985 -TimeoutSeconds $TimeoutSeconds | Out-Null

    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        try {
            $name = Invoke-PawVm -Target $t.Name -ScriptBlock { $env:COMPUTERNAME }
            Write-Host "[$($t.Name)] WinRM 준비됨 (게스트 이름: $name)"
            return $true
        } catch {
            Start-Sleep -Seconds 3
        }
    }
    throw "[$($t.Name)] 포트는 열렸지만 WinRM 인증/실행이 안 된다. Enable-GuestWinRM.ps1 과 자격증명을 확인."
}

function New-PawVmSession {
    <#
    .SYNOPSIS 타깃용 PSSession 을 만들어 캐시한다(이미 있으면 재사용).
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [switch]$Fresh
    )

    $t = Get-PawVmTarget -Target $Target
    if ($t.Kind -ne 'windows') {
        throw "$($t.Name) 는 Windows 타깃이 아니다. Linux 는 Invoke-PawSsh 를 쓴다."
    }

    if ($Fresh -and $script:Sessions.ContainsKey($t.Name)) {
        Remove-PSSession -Session $script:Sessions[$t.Name] -ErrorAction SilentlyContinue
        $script:Sessions.Remove($t.Name)
    }

    if ($script:Sessions.ContainsKey($t.Name)) {
        $s = $script:Sessions[$t.Name]
        if ($s.State -eq 'Opened') { return $s }
        Remove-PSSession -Session $s -ErrorAction SilentlyContinue
        $script:Sessions.Remove($t.Name)
    }

    if ([string]::IsNullOrWhiteSpace($t.Address)) {
        throw "$($t.Name) 의 Address 가 비어 있다. Initialize-PawVmConfig -Force 로 다시 입력해라."
    }

    $cred = Get-PawVmCredential -Target $t.Name
    try {
        $s = New-PSSession -ComputerName $t.Address -Credential $cred -Authentication Negotiate -ErrorAction Stop
    } catch {
        throw "[$($t.Name)] WinRM 세션 생성 실패($($t.Address)): $($_.Exception.Message)`n확인: VM 전원, 게스트 WinRM(Enable-GuestWinRM.ps1), 호스트 TrustedHosts(Setup-VmAccess.ps1)."
    }
    $script:Sessions[$t.Name] = $s
    return $s
}

function Invoke-PawVm {
    <#
    .SYNOPSIS 게스트 안에서 PowerShell 을 실행하고 출력을 그대로 돌려준다.
    .EXAMPLE Invoke-PawVm -Target stella -ScriptBlock { sc.exe query PawDrv }
    .EXAMPLE Invoke-PawVm -Target stella -Command 'certutil -encode C:\pawprint-staging\a.txt C:\pawprint-staging\a.b64'
    #>
    [CmdletBinding(DefaultParameterSetName = 'Block')]
    param(
        [string]$Target,
        [Parameter(Mandatory, ParameterSetName = 'Block')][scriptblock]$ScriptBlock,
        [Parameter(Mandatory, ParameterSetName = 'Line')][string]$Command,
        [object[]]$ArgumentList = @()
    )

    $s = New-PawVmSession -Target $Target
    if ($PSCmdlet.ParameterSetName -eq 'Line') {
        $ScriptBlock = [scriptblock]::Create($Command)
    }

    try {
        return Invoke-Command -Session $s -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ErrorAction Stop
    } catch {
        throw "[$Target] 게스트 명령 실패: $($_.Exception.Message)"
    }
}

function Copy-PawVmFile {
    <#
    .SYNOPSIS 호스트↔게스트 파일 복사. 기본은 호스트→게스트.
    .EXAMPLE Copy-PawVmFile -Target stella -Path installer\PawprintSensorSetup.exe -Destination C:\pawprint-staging\
    .EXAMPLE Copy-PawVmFile -Target stella -Path C:\ProgramData\Pawprint\pawprint-sensor.log -Destination .\tmp\ -FromGuest
    #>
    [CmdletBinding()]
    param(
        [string]$Target,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Destination,
        [switch]$FromGuest,
        [switch]$Recurse
    )

    $s = New-PawVmSession -Target $Target
    try {
        if ($FromGuest) {
            Copy-Item -Path $Path -Destination $Destination -FromSession $s -Recurse:$Recurse -Force -ErrorAction Stop
        } else {
            if (-not (Test-Path $Path)) { throw "호스트에 원본이 없다: $Path" }
            Copy-Item -Path $Path -Destination $Destination -ToSession $s -Recurse:$Recurse -Force -ErrorAction Stop
        }
    } catch {
        throw "[$Target] 파일 복사 실패($Path → $Destination): $($_.Exception.Message)"
    }
}

# ------------------------------------------------------------------ Linux(ssh)

function Invoke-PawSsh {
    <#
    .SYNOPSIS Linux 타깃에 ssh 로 명령을 보낸다(키 인증 전제, sudo 없는 것만).
    #>
    [CmdletBinding()]
    param(
        [string]$Target = 'server',
        [Parameter(Mandatory)][string]$Command
    )

    $t = Get-PawVmTarget -Target $Target
    if ($t.Kind -ne 'linux') { throw "$($t.Name) 는 Linux 타깃이 아니다." }

    $dest = "$($t.SshUser)@$($t.Address)"
    $out = & ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new $dest $Command 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "[$($t.Name)] ssh 실패(exit $LASTEXITCODE): $($out -join '; ')`nssh 키가 없으면 Setup-VmAccess.ps1 로 먼저 등록할 것."
    }
    return $out
}

function Copy-PawSshFile {
    <#
    .SYNOPSIS Linux 타깃으로 scp 복사(기본 호스트→게스트).
    #>
    [CmdletBinding()]
    param(
        [string]$Target = 'server',
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Destination,
        [switch]$FromGuest,
        [switch]$Recurse
    )

    $t = Get-PawVmTarget -Target $Target
    if ($t.Kind -ne 'linux') { throw "$($t.Name) 는 Linux 타깃이 아니다." }

    $dest = "$($t.SshUser)@$($t.Address)"
    $opts = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new')
    if ($Recurse) { $opts += '-r' }

    if ($FromGuest) {
        $out = & scp @opts "${dest}:$Path" $Destination 2>&1
    } else {
        if (-not (Test-Path $Path)) { throw "호스트에 원본이 없다: $Path" }
        $out = & scp @opts $Path "${dest}:$Destination" 2>&1
    }
    if ($LASTEXITCODE -ne 0) {
        throw "[$($t.Name)] scp 실패(exit $LASTEXITCODE): $($out -join '; ')"
    }
    return $out
}

# ------------------------------------------------------------------ 서버 조회

function Get-PawServerApi {
    <#
    .SYNOPSIS 서버 API 를 호출해 객체로 돌려준다.
    .EXAMPLE Get-PawServerApi -Path /api/hosts
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $cfg = Get-PawVmConfig
    $uri = $cfg.ServerApi.TrimEnd('/') + '/' + $Path.TrimStart('/')
    try {
        return Invoke-RestMethod -Uri $uri -TimeoutSec 15 -ErrorAction Stop
    } catch {
        throw "서버 API 실패($uri): $($_.Exception.Message)`n서버 VM 전원과 pawprint.service 를 확인."
    }
}

Export-ModuleMember -Function `
    Initialize-PawVmConfig, Get-PawVmConfig, Get-PawVmTarget, Get-PawVmCredDir, Get-PawVmCredential, Get-PawVmEncryptionPassword, `
    Invoke-PawVmrun, Copy-PawVmFileTools, Invoke-PawVmTools, Install-PawGuestWinRM, `
    Get-PawVmState, Start-PawVm, Stop-PawVm, `
    Get-PawVmSnapshot, New-PawVmSnapshot, Restore-PawVmSnapshot, `
    Wait-PawVmPort, Wait-PawVmReady, New-PawVmSession, Invoke-PawVm, Copy-PawVmFile, `
    Invoke-PawSsh, Copy-PawSshFile, Get-PawServerApi
