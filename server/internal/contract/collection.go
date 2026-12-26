package contract

import "encoding/json"

// 심각도 상수. 베이스라인 활동은 SevInfo 를 사용한다.
const (
	SevInfo = "info"
	SevLow  = "low"
	SevMed  = "med"
	SevHigh = "high"
	SevCrit = "crit"
)

// CollectionTiers 는 이벤트 타입 → 등급(T1 core / T2 context) 배정표.
// 표 밖 타입은 Fallback(기본 drop=T3). 번들 "collection.tiers" 와 동일 형식(COLLECTION_TIERS §4).
type CollectionTiers struct {
	Core     []string `json:"core"`     // T1: 주기 업로드
	Context  []string `json:"context"`  // T2: T0 발생 시 문맥 창만 업로드
	Fallback string   `json:"fallback"` // "drop"(기본) | "core" | "context"
}

// ContextWindow 는 T0(alert) 전후로 T2 를 함께 올리는 문맥 창(초).
type ContextWindow struct {
	BeforeSec int `json:"before_sec"`
	AfterSec  int `json:"after_sec"`
}

// UploadPolicy 는 업로드 모드·주기. 모드: alert_only / core(기본) / full.
type UploadPolicy struct {
	Mode       string `json:"mode"`
	IntervalMs int    `json:"interval_ms"`
}

// RetentionPolicy 는 로컬 events.db 보관 정책.
type RetentionPolicy struct {
	Hours   int `json:"hours"`
	DBMaxMB int `json:"db_max_mb"`
}

// CollectionBlock 은 번들 "collection" 블록과 동일 형식의 수집 등급제 정책.
// 서버는 저장·배포만 하고 해석하지 않으므로 suppress(when/unless 문법)는 원문 그대로 보관한다.
// suppress 가 비어 있지 않으면 센서 내장 기본 억제를 통째로 대체한다(번들이 권위).
type CollectionBlock struct {
	Tiers         CollectionTiers   `json:"tiers"`
	ContextWindow ContextWindow     `json:"context_window"`
	Upload        UploadPolicy      `json:"upload"`
	Retention     RetentionPolicy   `json:"retention"`
	Suppress      []json.RawMessage `json:"suppress,omitempty"`
}

// CollectionPolicy 는 센서가 어떤 행위를 수집할지 정하는 데이터 기반 정책.
// 재빌드 없이 수집 범위를 조정하기 위한 계층(Sysmon 설정에 해당).
// EventTypes/FileExtensions 는 긴급 오버라이드 계층(판정 이전 최우선 드롭),
// Collection 은 수집 등급제 블록(COLLECTION_TIERS)이다.
type CollectionPolicy struct {
	Version        int              `json:"version"`
	EventTypes     map[string]bool  `json:"event_types"`     // 이벤트 타입별 수집 on/off
	FileExtensions []string         `json:"file_extensions"` // file_event 수집 대상 확장자(소문자, 점 포함). 비면 전체
	MaxQueue       int              `json:"max_queue"`       // 센서 큐 상한
	HeartbeatMs    int              `json:"heartbeat_ms"`    // 하트비트 주기(ms)
	Collection     *CollectionBlock `json:"collection,omitempty"`
}

// DefaultCollectionPolicy 는 기본 수집 정책을 돌려준다.
// 모든 이벤트 타입을 켜되, file_event 는 실행/스크립트 계열 확장자로 좁혀 폭주를 막는다.
func DefaultCollectionPolicy() CollectionPolicy {
	return CollectionPolicy{
		Version: 1,
		EventTypes: map[string]bool{
			string(EvProcessCreate):    true,
			string(EvProcessTerminate): true,
			string(EvThreadCreate):     true,
			string(EvImageLoad):        true,
			string(EvFileEvent):        true,
			string(EvRegistryEvent):    true,
			string(EvNetworkConnect):   true,
			string(EvDnsQuery):         true,
			string(EvProcessAccess):    true,
			string(EvServiceInstall):   true,
			string(EvScheduledTask):    true,
			string(EvAuthLogon):        true,
		},
		// 센서 기본값(agent/service/config.cpp LoadDefaults)과 일치시킨다.
		// .msi/.vbe/랜섬 확장자는 T2 의존 서버 룰(0024/0084/0123) 승격 이관을 위한 추가.
		FileExtensions: []string{
			".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd",
			".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".scr",
			".msi", ".vbe",
			".locked", ".encrypted", ".encrypt", ".crypted", ".crypt", ".cryp1",
			".lockbit", ".abcd", ".akira", ".conti", ".ryk", ".ryuk",
			".wncry", ".wcry", ".blackbasta", ".basta", ".play", ".royal",
			".hive", ".clop", ".cl0p", ".revil", ".sodinokibi", ".maze",
			".egregor", ".darkside", ".blackcat", ".alphv", ".phobos",
			".dharma", ".makop", ".medusa", ".8base", ".qilin", ".rhysida",
		},
		MaxQueue:    100000,
		HeartbeatMs: 30000,
		Collection:  DefaultCollectionBlock(),
	}
}

// DefaultCollectionBlock 은 센서 내장 기본값(collection/tier.cpp LoadDefaults)과 같은
// 수집 등급제 기본 블록을 돌려준다. 기본값·근거는 docs/COLLECTION_TIERS.md §2·§4.
// suppress 는 비워 둔다: 빈 목록이면 센서가 자기 내장 억제(SUP-0001/0002)를 그대로 쓴다.
func DefaultCollectionBlock() *CollectionBlock {
	return &CollectionBlock{
		Tiers: CollectionTiers{
			Core: []string{
				string(EvProcessCreate), string(EvProcessTerminate),
				string(EvNetworkConnect), string(EvDnsQuery),
				string(EvRegistryEvent), string(EvProcessAccess),
				string(EvNamedPipe), string(EvServiceInstall),
				string(EvScheduledTask), string(EvAuthLogon),
				string(EvWmiActivity), string(EvScriptBlock),
			},
			Context:  []string{string(EvImageLoad), string(EvFileEvent), string(EvThreadCreate)},
			Fallback: "drop",
		},
		ContextWindow: ContextWindow{BeforeSec: 60, AfterSec: 120},
		Upload:        UploadPolicy{Mode: "core", IntervalMs: 5000},
		Retention:     RetentionPolicy{Hours: 24, DBMaxMB: 1024},
	}
}
