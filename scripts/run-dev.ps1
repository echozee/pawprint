# Windows 개발 실행 스크립트.
# 사전: Go 1.22+ 설치 (https://go.dev/dl/). 이 스크립트는 올인원 서버를 띄우고,
#       별도 창에서 레퍼런스 에이전트로 end-to-end 를 검증한다.
# 사용:  powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location (Join-Path $root "server")

Write-Host "[1/2] Pawprint 올인원 서버 기동 (:8080) — 콘솔: http://localhost:8080/" -ForegroundColor Cyan
$console = Join-Path $root "prototype\server-ui.html"
$rules = Join-Path $root "rules"
Start-Process -FilePath "go" -ArgumentList @("run", "./cmd/pawprint", "-addr", ":8080", "-console", "`"$console`"", "-rules", "`"$rules`"")

Start-Sleep -Seconds 3
Write-Host "[2/2] 레퍼런스 에이전트 실행 (샘플 공격 체인 업로드 → 탐지 생성)" -ForegroundColor Cyan
go run ./cmd/refagent -server http://localhost:8080 -host FIN-PC-012

Pop-Location
