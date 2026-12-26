// api-server: 웹 콘솔을 마주하는 API.
// 운영에서는 ClickHouse/PostgreSQL 를 공유 저장소로 사용해 ingest-gw 와 상태를 공유한다.
// (MVP 메모리 저장소는 프로세스별이므로, 단일 노드 데모는 cmd/pawprint 올인원을 쓴다.)
//
//	go run ./cmd/api -addr :8090 -console ../prototype/server-ui.html [-demo]
package main

import (
	"flag"
	"log"
	"net/http"

	"pawprint/server/internal/apisvc"
	"pawprint/server/internal/store"
)

func main() {
	addr := flag.String("addr", ":8090", "API 리슨 주소")
	console := flag.String("console", "", "콘솔 HTML 경로 (prototype/server-ui.html)")
	demo := flag.Bool("demo", false, "데모 호스트 3대(FIN-PC-012/FILESRV01/DC01)를 시드한다. 기존 동작(시드 포함)을 원하면 지정")
	flag.Parse()

	// 기본은 시드 없는 빈 저장소. -demo 를 주면 예전처럼 데모 호스트를 시드한다.
	var st *store.Mem
	if *demo {
		st = store.NewMemWithDemo()
	} else {
		st = store.NewMem()
	}
	svc := apisvc.New(st, *console)

	mux := http.NewServeMux()
	svc.Routes(mux)

	log.Printf("Pawprint api-server listening on %s (console=%q)", *addr, *console)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
