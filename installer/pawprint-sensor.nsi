; pawprint-sensor.nsi
; Pawprint EDR 센서 단일 설치본(NSIS).
; 실행하면 서버 주소 입력 → 테스트 인증서 신뢰 등록 → 레지스트리 설정 →
; 테스트 서명 모드 활성화 → 커널 드라이버 설치 → 센서 서비스 등록까지 수행한다.
; 테스트 서명을 처음 켜는 호스트는 재부팅 1회 후 (서비스/드라이버 자동 시작으로) 서버에 자동 등록된다.

Unicode true
!include "MUI2.nsh"
!include "nsDialogs.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

; ---- 페이로드 소스 폴더(빌드 산출물) ----
!define PAYLOAD "..\dist\pawprint-sensor-installer"
!define DEFAULT_SERVER "http://127.0.0.1:8080"

Name "Pawprint EDR Sensor"
OutFile "PawprintSensorSetup.exe"
InstallDir "$PROGRAMFILES64\Pawprint\Sensor"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show
BrandingText "Pawprint Security"

Var ServerUrl
Var Dialog
Var UrlText
Var NeedReboot
Var LogHandle

; ---- 설치 로그(C:\ProgramData\Pawprint\install.log) ----
; 도구 출력(pnputil/bcdedit/sc)을 파일로 남겨 설치 실패 원인을 사후 확인할 수 있게 한다.
!define LOGFILE "C:\ProgramData\Pawprint\install.log"
!macro LogLine TEXT
  ${If} $LogHandle != ""
    FileWrite $LogHandle "${TEXT}$\r$\n"
  ${EndIf}
  DetailPrint "${TEXT}"
!macroend
!define Log "!insertmacro LogLine"

; ---- UI 페이지 ----
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
Page custom ServerPageCreate ServerPageLeave
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TEXT "Pawprint 센서 설치가 완료되었습니다.$\r$\n서버 콘솔의 호스트 목록에서 이 컴퓨터가 online 으로 표시되는지 확인하세요."
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "Korean"
!insertmacro MUI_LANGUAGE "English"

; ---- 서버 주소 입력 페이지 ----
Function ServerPageCreate
  !insertmacro MUI_HEADER_TEXT "서버 설정" "이 센서가 접속할 Pawprint 서버 주소를 입력하세요."
  nsDialogs::Create 1018
  Pop $Dialog
  ${If} $Dialog == error
    Abort
  ${EndIf}
  ${NSD_CreateLabel} 0 0 100% 24u "서버 베이스 URL (끝에 슬래시 없이). 예: http://edr.example.com:8443"
  Pop $0
  ${NSD_CreateText} 0 28u 100% 13u "$ServerUrl"
  Pop $UrlText
  nsDialogs::Show
FunctionEnd

Function ServerPageLeave
  ${NSD_GetText} $UrlText $ServerUrl
  ${If} $ServerUrl == ""
    MessageBox MB_ICONEXCLAMATION "서버 주소를 입력하세요."
    Abort
  ${EndIf}
FunctionEnd

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "이 설치본은 64비트 Windows 전용입니다."
    Abort
  ${EndIf}
  StrCpy $ServerUrl "${DEFAULT_SERVER}"
  StrCpy $NeedReboot "0"
  SetRegView 64
FunctionEnd

; ---- 기존 실행분 안전 종료(재설치 지원) ----
; 센서 서비스 → 잔여 PawSensor.exe 프로세스 → 커널 드라이버 순으로 내린다.
; 1) 서비스는 SCM stop(SERVICE_CONTROL_STOP) 으로 정상 종료 요청 후 최대 30초 대기.
; 2) 그래도 프로세스가 남아 있으면(콘솔 모드로 수동 실행한 경우 등) taskkill 로 종료 요청 → 3초 후 강제 종료.
; 3) 드라이버가 로드돼 있으면 fltmc unload 로 내려 새 .sys 가 즉시 적용되게 한다. 실패하면 재부팅 플래그.
; 호출 전에 ${DisableX64FSRedirection} 상태여야 한다(네이티브 sc/fltmc/taskkill 사용).
Function StopRunningSensor
  ; 1) 센서 서비스 정상 종료
  nsExec::ExecToStack '"$SYSDIR\sc.exe" query PawSensor'
  Pop $0
  Pop $1
  ${If} $0 == 0
    nsExec::ExecToStack '"$SYSDIR\cmd.exe" /c sc query PawSensor | find "STOPPED"'
    Pop $0
    Pop $1
    ${If} $0 != 0
      ${Log} "기존 PawSensor 서비스 실행 중 — 정상 종료 요청"
      nsExec::ExecToStack '"$SYSDIR\sc.exe" stop PawSensor'
      Pop $0
      Pop $1
      StrCpy $R0 0
      ${Do}
        nsExec::ExecToStack '"$SYSDIR\cmd.exe" /c sc query PawSensor | find "STOPPED"'
        Pop $0
        Pop $1
        ${If} $0 == 0
          ${ExitDo}
        ${EndIf}
        IntOp $R0 $R0 + 1
        ${If} $R0 >= 30
          ${Log} "경고: PawSensor 서비스가 30초 안에 멈추지 않음 — 강제 종료로 전환"
          ${ExitDo}
        ${EndIf}
        Sleep 1000
      ${Loop}
      ${If} $R0 < 30
        ${Log} "PawSensor 서비스 중지 확인($R0초)"
      ${EndIf}
    ${EndIf}
  ${EndIf}

  ; 2) 잔여 PawSensor.exe 프로세스 종료(서비스가 안 멈췄거나 콘솔 모드로 떠 있는 경우)
  nsExec::ExecToStack '"$SYSDIR\cmd.exe" /c tasklist /FI "IMAGENAME eq PawSensor.exe" | find /i "PawSensor.exe"'
  Pop $0
  Pop $1
  ${If} $0 == 0
    ${Log} "PawSensor.exe 프로세스 잔존 — 종료 요청(taskkill)"
    nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /IM PawSensor.exe'
    Pop $0
    Pop $1
    Sleep 3000
    nsExec::ExecToStack '"$SYSDIR\cmd.exe" /c tasklist /FI "IMAGENAME eq PawSensor.exe" | find /i "PawSensor.exe"'
    Pop $0
    Pop $1
    ${If} $0 == 0
      ${Log} "PawSensor.exe 가 응답하지 않음 — 강제 종료(taskkill /F)"
      nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /IM PawSensor.exe'
      Pop $0
      Pop $1
      ${Log} "taskkill /F 종료코드 $0: $1"
      Sleep 1000
    ${Else}
      ${Log} "PawSensor.exe 종료 확인"
    ${EndIf}
  ${EndIf}

  ; 3) 로드된 드라이버 언로드(새 PawDrv.sys 즉시 적용)
  nsExec::ExecToStack '"$SYSDIR\cmd.exe" /c fltmc filters | find /i "PawDrv"'
  Pop $0
  Pop $1
  ${If} $0 == 0
    ${Log} "PawDrv 드라이버 로드 중 — fltmc unload"
    nsExec::ExecToStack '"$SYSDIR\fltmc.exe" unload PawDrv'
    Pop $0
    Pop $1
    ${Log} "fltmc unload 종료코드 $0: $1"
    StrCpy $R0 0
    ${Do}
      nsExec::ExecToStack '"$SYSDIR\cmd.exe" /c fltmc filters | find /i "PawDrv"'
      Pop $0
      Pop $1
      ${If} $0 != 0
        ${ExitDo}
      ${EndIf}
      IntOp $R0 $R0 + 1
      ${If} $R0 >= 10
        ${ExitDo}
      ${EndIf}
      Sleep 1000
    ${Loop}
    ${If} $R0 >= 10
      ${Log} "경고: PawDrv 언로드 실패 — 새 드라이버는 재부팅 후 적용됩니다"
      StrCpy $NeedReboot "1"
      SetRebootFlag true
    ${Else}
      ${Log} "PawDrv 언로드 확인"
    ${EndIf}
  ${EndIf}
FunctionEnd

; ---- 설치 ----
Section "Pawprint Sensor" SecMain
  ; 0) 상태 디렉터리 + 설치 로그 열기(append). 종료/복사 단계 실패도 로그에 남도록 가장 먼저 연다.
  CreateDirectory "C:\ProgramData\Pawprint"
  ClearErrors
  FileOpen $LogHandle "${LOGFILE}" a
  ${If} ${Errors}
    StrCpy $LogHandle ""
  ${Else}
    FileSeek $LogHandle 0 END
  ${EndIf}
  ${Log} "===== Pawprint Sensor 설치 시작 (server=$ServerUrl) ====="

  ; 0-1) 기존 설치 갱신 시 실행 중인 센서/드라이버를 먼저 안전 종료(PawSensor.exe 잠김으로 파일 복사 실패 방지)
  ${DisableX64FSRedirection}
  Call StopRunningSensor
  ${EnableX64FSRedirection}

  SetOutPath "$INSTDIR"
  File "${PAYLOAD}\PawSensor.exe"
  File "${PAYLOAD}\PawprintTestCert.cer"
  SetOutPath "$INSTDIR\driver"
  File "${PAYLOAD}\driver\PawDrv.sys"
  File "${PAYLOAD}\driver\PawDrv.inf"
  File "${PAYLOAD}\driver\pawdrv.cat"
  ; 로컬 룰 번들(기본). 서버가 내려준 번들(C:\ProgramData\Pawprint\localrules.json)이 있으면 그쪽이 우선.
  SetOutPath "$INSTDIR\rules"
  File "${PAYLOAD}\rules\localrules.json"
  SetOutPath "$INSTDIR"

  ; 1) 테스트 인증서 신뢰 등록(Root + TrustedPublisher)
  DetailPrint "테스트 인증서 신뢰 등록..."
  nsExec::ExecToLog 'certutil -addstore -f Root "$INSTDIR\PawprintTestCert.cer"'
  Pop $0
  nsExec::ExecToLog 'certutil -addstore -f TrustedPublisher "$INSTDIR\PawprintTestCert.cer"'
  Pop $0

  ; 2) 레지스트리(서버 주소) — 64비트 네이티브 뷰
  DetailPrint "서버 주소 기록: $ServerUrl"
  WriteRegStr HKLM "SOFTWARE\Pawprint\Sensor" "ServerBaseUrl" "$ServerUrl"

  ; 4) 테스트 서명 모드 확인/활성화
  ; NSIS 설치본은 32비트 프로세스라 WOW64 파일 시스템 리디렉션이 걸린다.
  ; SysWOW64 에는 bcdedit 가 없고, 32비트 setupapi 는 드라이버 서비스 설치를 거부하므로
  ; 아래 시스템 도구 호출 구간에서는 리디렉션을 끄고 네이티브(System32) 바이너리를 쓴다.
  ${DisableX64FSRedirection}
  DetailPrint "테스트 서명 모드 확인..."
  nsExec::ExecToStack '"$SYSDIR\cmd.exe" /c bcdedit /enum "{current}" | find /i "testsigning" | find /i "Yes"'
  Pop $0
  Pop $1
  ${If} $0 == 0
    ${Log} "테스트 서명 이미 활성화됨"
  ${Else}
    ${Log} "테스트 서명 활성화(재부팅 필요)"
    nsExec::ExecToStack '"$SYSDIR\bcdedit.exe" /set testsigning on'
    Pop $0
    Pop $1
    ${Log} "bcdedit 종료코드 $0: $1"
    ${If} $0 != 0
      ${Log} "경고: 테스트 서명을 켤 수 없어 드라이버 로드가 거부될 수 있습니다."
    ${EndIf}
    StrCpy $NeedReboot "1"
    SetRebootFlag true
  ${EndIf}

  ; 5) 드라이버 설치 — 1차: pnputil 로 INF(primitive driver) 설치, 2차: 서비스 수동 등록
  ${Log} "드라이버 설치(pnputil)..."
  nsExec::ExecToStack '"$SYSDIR\pnputil.exe" /add-driver "$INSTDIR\driver\PawDrv.inf" /install'
  Pop $0
  Pop $1
  ${Log} "pnputil 종료코드 $0"
  ${Log} "$1"

  ; INF 처리 결과 검증: PawDrv 서비스가 실제로 등록됐는지 확인
  nsExec::ExecToStack '"$SYSDIR\sc.exe" query PawDrv'
  Pop $0
  Pop $1
  ${If} $0 != 0
    ${Log} "INF 설치로 PawDrv 서비스가 등록되지 않음 — 수동 등록으로 대체"
    ; INF 의 [PawDrv.Service]/[PawDrv.AddRegistry] 와 동일한 내용을 직접 기록한다.
    ClearErrors
    CopyFiles /SILENT "$INSTDIR\driver\PawDrv.sys" "$SYSDIR\drivers\PawDrv.sys"
    ${If} ${Errors}
      ${Log} "오류: PawDrv.sys 를 $SYSDIR\drivers 로 복사 실패"
    ${EndIf}
    nsExec::ExecToStack '"$SYSDIR\sc.exe" create PawDrv type= filesys start= auto error= normal binPath= "$SYSDIR\drivers\PawDrv.sys" group= "FSFilter Activity Monitor" depend= FltMgr DisplayName= "PawDrv"'
    Pop $0
    Pop $1
    ${Log} "sc create PawDrv 종료코드 $0: $1"
    WriteRegStr   HKLM "SYSTEM\CurrentControlSet\Services\PawDrv" "Description" "Pawprint EDR Sensor Kernel Driver"
    WriteRegDWORD HKLM "SYSTEM\CurrentControlSet\Services\PawDrv\Parameters" "DebugFlags" 0
    WriteRegDWORD HKLM "SYSTEM\CurrentControlSet\Services\PawDrv\Parameters" "SupportedFeatures" 3
    WriteRegStr   HKLM "SYSTEM\CurrentControlSet\Services\PawDrv\Parameters\Instances" "DefaultInstance" "PawDrv Instance"
    WriteRegStr   HKLM "SYSTEM\CurrentControlSet\Services\PawDrv\Parameters\Instances\PawDrv Instance" "Altitude" "385200"
    WriteRegDWORD HKLM "SYSTEM\CurrentControlSet\Services\PawDrv\Parameters\Instances\PawDrv Instance" "Flags" 0
  ${EndIf}

  ; 최종 검증
  nsExec::ExecToStack '"$SYSDIR\sc.exe" query PawDrv'
  Pop $0
  Pop $1
  ${If} $0 != 0
    ${Log} "오류: 드라이버 서비스(PawDrv) 등록 실패: $1"
    MessageBox MB_ICONEXCLAMATION "커널 드라이버 설치에 실패했습니다.$\r$\n센서는 ETW 수집만으로 동작합니다. 로그: ${LOGFILE}"
  ${Else}
    ${Log} "드라이버 서비스 등록 확인"
    nsExec::ExecToLog '"$SYSDIR\sc.exe" config PawDrv start= auto'
    Pop $0
  ${EndIf}

  ; 6) 센서 사용자 서비스 등록(자동 시작)
  DetailPrint "PawSensor 서비스 등록..."
  nsExec::ExecToLog 'cmd /c sc create PawSensor binPath= "$INSTDIR\PawSensor.exe" start= auto DisplayName= "Pawprint EDR Sensor"'
  Pop $0
  nsExec::ExecToLog 'cmd /c sc description PawSensor "Pawprint EDR user-mode sensor"'
  Pop $0
  nsExec::ExecToLog 'cmd /c sc failure PawSensor reset= 86400 actions= restart/5000/restart/5000/restart/5000'
  Pop $0

  ; 7) 재부팅 불필요한 경우 즉시 로드/기동(기존 설치 갱신 시 센서 재시작)
  ${If} $NeedReboot == "0"
    ${Log} "드라이버 로드 및 센서 기동..."
    nsExec::ExecToStack '"$SYSDIR\fltmc.exe" load PawDrv'
    Pop $0
    Pop $1
    ${Log} "fltmc load 종료코드 $0: $1"
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop PawSensor'
    Pop $0
    Sleep 1500
    nsExec::ExecToLog '"$SYSDIR\sc.exe" start PawSensor'
    Pop $0
  ${EndIf}
  ${EnableX64FSRedirection}

  ; 8) 제거 정보 등록
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PawprintSensor" "DisplayName" "Pawprint EDR Sensor"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PawprintSensor" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PawprintSensor" "Publisher" "Pawprint Security"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PawprintSensor" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PawprintSensor" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PawprintSensor" "NoRepair" 1

  ${If} $NeedReboot == "1"
    ${Log} "설치 완료 — 재부팅이 필요합니다. 재부팅 후 센서가 자동 시작됩니다."
  ${Else}
    ${Log} "설치 완료."
  ${EndIf}
  ${If} $LogHandle != ""
    FileClose $LogHandle
    StrCpy $LogHandle ""
  ${EndIf}
SectionEnd

; ---- 제거 ----
Section "Uninstall"
  SetRegView 64
  ${DisableX64FSRedirection}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop PawSensor'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete PawSensor'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\fltmc.exe" unload PawDrv'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\rundll32.exe" SETUPAPI.DLL,InstallHinfSection DefaultUninstall 132 "$INSTDIR\driver\PawDrv.inf"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete PawDrv'
  Pop $0
  ; 수동 등록 경로로 복사된 드라이버 파일 제거(로드 중이면 재부팅 후 삭제)
  Delete /REBOOTOK "$SYSDIR\drivers\PawDrv.sys"
  ${EnableX64FSRedirection}

  DeleteRegKey HKLM "SOFTWARE\Pawprint"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PawprintSensor"

  Delete "$INSTDIR\driver\PawDrv.sys"
  Delete "$INSTDIR\driver\PawDrv.inf"
  Delete "$INSTDIR\driver\pawdrv.cat"
  RMDir  "$INSTDIR\driver"
  Delete "$INSTDIR\rules\localrules.json"
  RMDir  "$INSTDIR\rules"
  Delete "$INSTDIR\PawSensor.exe"
  Delete "$INSTDIR\PawprintTestCert.cer"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir  "$INSTDIR"
  ; 상태/로그(C:\ProgramData\Pawprint)는 보존.
SectionEnd
