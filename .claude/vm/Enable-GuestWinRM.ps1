# 게스트 VM 안에서 1회 실행: WinRM(PowerShell Remoting) 활성화
#
# 실행 방법: 보통은 아무것도 할 필요 없다 — VM 이 켜져 있으면 setup-vm.cmd 또는
#   Install-PawGuestWinRM -Target <이름>  이 vmrun(VMware Tools)으로 이 파일을 게스트에
# 복사·실행한다. 그게 실패할 때만 게스트 안 관리자 PowerShell 에 이 내용을 붙여넣어 실행.
#
# 하는 일: WinRM 서비스 자동 시작, HTTP(5985) 리스너, Private/Domain 방화벽 허용,
#          네트워크 프로필이 Public 이면 Private 로 변경(워크그룹 VM 필수),
#          로컬 계정 원격 관리자 토큰 허용(LocalAccountTokenFilterPolicy).

#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

# 워크그룹에서 Public 프로필이면 Enable-PSRemoting 이 거부한다 → Private 로 바꾼다
Get-NetConnectionProfile | Where-Object NetworkCategory -eq 'Public' |
    Set-NetConnectionProfile -NetworkCategory Private

Enable-PSRemoting -Force

# 로컬 관리자 계정이 원격에서 완전한 관리자 토큰을 받도록(UAC 원격 제한 해제)
New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null

# 방화벽: WinRM HTTP 허용(Enable-PSRemoting 이 만들지만 프로필 확장 겸 확인)
Enable-NetFirewallRule -DisplayGroup 'Windows 원격 관리' -ErrorAction SilentlyContinue
Enable-NetFirewallRule -DisplayGroup 'Windows Remote Management' -ErrorAction SilentlyContinue

# 확인 출력
winrm enumerate winrm/config/listener
Write-Host "`nWinRM 준비 완료. 호스트에서 테스트:" -ForegroundColor Green
Write-Host '  Test-NetConnection <이 VM IP> -Port 5985'
Write-Host '  .\.claude\vm\Setup-VmAccess.ps1 -Target <타깃>'
