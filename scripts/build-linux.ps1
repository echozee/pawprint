# Windows 에서 Ubuntu 배포용 서버 바이너리를 크로스 컴파일한다.
# 결과: dist/pawprint (Linux amd64). Docker 없이도 바이너리를 Ubuntu 로 복사해 실행 가능.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null

Push-Location (Join-Path $root "server")
$env:GOOS = "linux"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
Write-Host "building pawprint (linux/amd64) ..." -ForegroundColor Cyan
go build -o (Join-Path $dist "pawprint") ./cmd/pawprint
Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED
Pop-Location
Write-Host "완료: $dist\pawprint  → Ubuntu 로 복사 후 ./pawprint -addr :8080 실행" -ForegroundColor Green
