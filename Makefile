# Pawprint 빌드 (Linux/Ubuntu 또는 WSL/Git Bash + make).
# Windows PowerShell 사용자는 scripts\run-dev.ps1 / scripts\build-linux.ps1 참고.
SERVER=./server

.PHONY: run build build-linux proto tidy test
run:            ## 올인원 서버 개발 실행
	cd $(SERVER) && go run ./cmd/pawprint -addr :8080 -console ../prototype/server-ui.html
refagent:       ## 레퍼런스 에이전트
	cd $(SERVER) && go run ./cmd/refagent -server http://localhost:8080 -host FIN-PC-012
build:          ## 현재 OS 바이너리
	cd $(SERVER) && go build -o ../dist/ ./cmd/...
build-linux:    ## Ubuntu 배포용 크로스 컴파일
	cd $(SERVER) && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o ../dist/pawprint ./cmd/pawprint
proto:          ## Protobuf 코드 생성 (buf 필요)
	cd proto && buf generate
tidy:
	cd $(SERVER) && go mod tidy
test:
	cd $(SERVER) && go test ./...
