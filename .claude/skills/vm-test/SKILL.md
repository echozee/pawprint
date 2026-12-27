---
name: vm-test
description: Pawprint 테스트 VM 에 빌드 산출물을 배포·설치하고 발화 테스트·로그 확인을 한다. "VM 에 배포해", "VM 에 설치해", "VM 에서 테스트해", "센서 로그 봐", "스냅샷 찍어/되돌려", "서버 재배포" 류 요청에 사용.
---

# Pawprint VM 배포·테스트 절차

모든 조작은 `.claude\vm\PawVm.psm1` 을 통해 한다. 통로는 WinRM(명령·파일, stdout 그대로,
관리자 토큰이라 UAC 없음) + vmrun(전원·스냅샷, 암호화 VM 은 -vp 자동 처리). 설정은
`.claude\vm\vm-config.psd1`(저장소 밖. 없으면 `Initialize-PawVmConfig` 가 물어서 만든다.
형식은 `vm-config.example.psd1` 참고), 비밀값은 `%LOCALAPPDATA%\Pawprint\*.xml`(DPAPI, 리포 밖).

타깃: `stella`(Win11, 기존 센서 설치됨, **VMware 암호화 VM**),
`win10`(두 번째 호스트 후보), `server`(Ubuntu, ssh 키 인증). 주소·경로는 설정 파일에서 읽는다.

## 기본 명령 패턴

항상 모듈을 먼저 로드한다 (PowerShell 툴, 상태가 세션 간 유지되지 않으므로 한 호출 안에서):

```powershell
Import-Module .\.claude\vm\PawVm.psm1 -Force; <명령>
```

| 하고 싶은 것 | 명령 |
|---|---|
| 전원 상태 | `Get-PawVmState -Target stella` |
| 켜고 WinRM 대기 | `Start-PawVm -Target stella -Wait` |
| 게스트 명령 실행 | `Invoke-PawVm -Target stella -ScriptBlock { sc.exe query PawDrv }` |
| 파일 호스트→게스트 | `Copy-PawVmFile -Target stella -Path <로컬> -Destination C:\pawprint-staging\` |
| 파일 게스트→호스트 | `Copy-PawVmFile ... -FromGuest` (dmp·로그 회수) |
| 스냅샷/복구 | `New-PawVmSnapshot -Target stella` / `Restore-PawVmSnapshot -Name <이름> -Start` |
| WinRM 없이 게스트 조작 | `Copy-PawVmFileTools` / `Invoke-PawVmTools` (VMware Tools 경유, 자격증명만 필요) |
| 게스트 WinRM 자동 설치 | `Install-PawGuestWinRM -Target stella` (Enable-GuestWinRM.ps1 푸시·실행) |
| 센서 배포+설치+검증 | `.\.claude\vm\Deploy-Sensor.ps1 [-Target stella] [-Snapshot] [-DriverDemandStart]` |
| 발화 테스트 | `.\.claude\vm\Test-Sensor.ps1 [-Command '...'] [-ExpectRuleId PAW-R-...]` |
| 서버 빌드 배포 | `.\.claude\vm\Deploy-Server.ps1` / `-Check` (상태만) |
| 서버 API 조회 | `Get-PawServerApi -Path /api/detections` |
| Ubuntu 명령 | `Invoke-PawSsh -Command 'journalctl -u pawprint -n 30 --no-pager'` |

## 필수 규칙

1. **새 커널 드라이버 빌드를 설치할 때는 반드시** ① 설치 전 `-Snapshot` ② `-DriverDemandStart`
   (sc config PawDrv start= demand) ③ 재부팅·동작 검증 후에야
   `Invoke-PawVm { sc.exe config PawDrv start= auto }` (CLAUDE.md 의 드라이버 검증 규칙).
2. 발화 테스트는 무해 명령만(기본 `certutil -encode` → PAW-R-0043). vssadmin·net stop 류 금지.
3. Ubuntu `sudo` 는 비대화형으로 불가 — 빌드까지만 하고 redeploy.sh 한 줄은 사용자에게 출력해
   직접 실행하게 한다(Deploy-Server.ps1 이 해 준다).
4. VM 이 안 붙으면 순서대로: `Get-PawVmState`(전원) → `Wait-PawVmPort -Port 5985`(네트워크)
   → 자격증명 없음(`setup-vm.cmd` 더블클릭 안내) → 게스트 WinRM 미설정이면
   `Install-PawGuestWinRM -Target <이름>` 으로 직접 설치(vmrun 경유라 WinRM 불필요).
   추측으로 재시도 반복하지 않는다.
5. BSOD/행 걸림 의심 시: `Restore-PawVmSnapshot` 후 `-FromGuest` 로
   `C:\Windows\Minidump\*.dmp` 회수 → 스냅샷으로 되돌린 뒤 WinDbg 로 분석.
6. win10 타깃 첫 사용 시: VM 켜고 IP 실측(`Invoke-PawVmTools -Target win10 -Command 'ipconfig'`
   또는 vmrun getGuestIPAddress) → `Initialize-PawVmConfig -Force` 로 Address 채움 →
   `Install-PawGuestWinRM -Target win10`. 자격증명이 없으면 사용자에게 `setup-vm.cmd win10` 안내.

## 1회 설정이 안 되어 있을 때

자격증명 파일(`%LOCALAPPDATA%\Pawprint\<target>.cred.xml`)이 없거나 ssh 키 인증이 실패하면
사용자에게 **프로젝트 루트의 `setup-vm.cmd` 를 더블클릭**하라고 안내한다(파일 탐색기에서).
비밀번호가 대화에 남지 않도록 사용자가 직접 실행해야 하며, 이 한 번으로:
UAC 승격 → TrustedHosts → stella 자격증명+VM 암호 → win10 자격증명 → server ssh 키 생성·등록까지
전부 처리된다. 특정 타깃만 다시 하려면 `setup-vm.cmd stella` 처럼 인자를 준다.
게스트 WinRM 은 VM 이 켜져 있으면 setup-vm.cmd(또는 `Install-PawGuestWinRM`)가 vmrun 으로
자동 설치하므로 사용자가 게스트에 들어가 복붙할 필요가 없다. 그래도 실패하면 그때만
게스트 안 관리자 PowerShell 에서 `Enable-GuestWinRM.ps1` 직접 실행을 안내한다.
