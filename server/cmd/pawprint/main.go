// pawprint: 단일 노드 개발/데모용 올인원 바이너리.
// ingest 게이트웨이(/v1/*)와 콘솔 API(/api/*, /)를 하나의 프로세스/메모리 저장소로 서빙한다.
// 운영에서는 cmd/ingest, cmd/api 를 분리하고 ClickHouse/PostgreSQL 로 상태를 공유한다.
//
// 개발(Windows):   go run ./cmd/pawprint -addr :8080 -console ../prototype/server-ui.html [-demo]
// 배포(Ubuntu):    GOOS=linux GOARCH=amd64 go build -o pawprint ./cmd/pawprint
package main

import (
	"flag"
	"log"
	"net/http"

	"pawprint/server/internal/apisvc"
	"pawprint/server/internal/ingestsvc"
	"pawprint/server/internal/rules"
	"pawprint/server/internal/store"
)

func main() {
	addr := flag.String("addr", ":8080", "리슨 주소")
	console := flag.String("console", "", "콘솔 HTML 경로 (prototype/server-ui.html)")
	rulesDir := flag.String("rules", "./rules", "탐지 룰 YAML 디렉터리 (rules/*.yaml)")
	demo := flag.Bool("demo", false, "데모 호스트 3대(FIN-PC-012/FILESRV01/DC01)를 시드한다. 기존 동작(시드 포함)을 원하면 지정")
	flag.Parse()

	// 룰은 기동 시 한 번 읽는다. 파일이 깨져 있으면 기동을 거부해 잘못된 룰팩으로 운영되지 않게 한다.
	set, err := rules.LoadDir(*rulesDir)
	if err != nil {
		log.Fatalf("룰 로드 실패: %v", err)
	}
	log.Printf("룰 로드: %d개(활성 %d개) from %s", set.Len(), len(set.Enabled()), *rulesDir)

	// ingest 와 api 가 하나의 저장소를 공유한다.
	// 기본은 시드 없는 빈 저장소. -demo 를 주면 예전처럼 데모 호스트를 시드한다.
	var st *store.Mem
	if *demo {
		st = store.NewMemWithDemo()
	} else {
		st = store.NewMem()
	}
	mux := http.NewServeMux()
	ingestsvc.New(st, set).Routes(mux)
	apisvc.New(st, *console).WithRules(set).Routes(mux)

	log.Printf("Pawprint all-in-one listening on %s", *addr)
	log.Printf("  센서 수집:  POST http://localhost%s/v1/events", *addr)
	log.Printf("  콘솔:       http://localhost%s/   (console=%q)", *addr, *console)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
