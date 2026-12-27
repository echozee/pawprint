// Package contract 는 센서(Agent)와 서버가 주고받는 메시지 구조를 정의한다.
// 필드명은 proto/ 의 Protobuf 계약 및 docs/LOG_SCHEMA.md 와 일치시킨다.
// M1 부트스트랩은 이 구조를 HTTP+JSON 으로 전송하고,
// 이후 동일 필드명으로 gRPC/Protobuf 전송으로 교체한다.
package contract

// EventType 은 수집 이벤트 유형 (LOG_SCHEMA 3장).
type EventType string

const (
	EvProcessCreate    EventType = "process_create"
	EvProcessTerminate EventType = "process_terminate"
	EvThreadCreate     EventType = "thread_create"
	EvImageLoad        EventType = "image_load"
	EvFileEvent        EventType = "file_event"
	EvRegistryEvent    EventType = "registry_event"
	EvNetworkConnect   EventType = "network_connect"
	EvDnsQuery         EventType = "dns_query"
	EvProcessAccess    EventType = "process_access"
	EvNamedPipe        EventType = "named_pipe"
	EvWmiActivity      EventType = "wmi_activity"
	EvScriptBlock      EventType = "script_block"
	EvAuthLogon        EventType = "auth_logon"
	EvServiceInstall   EventType = "service_install"
	EvScheduledTask    EventType = "scheduled_task"
)

// EventCommon 은 모든 이벤트가 공유하는 공통 필드.
type EventCommon struct {
	EventID           string `json:"event_id"`
	EventType         EventType `json:"event_type"`
	Action            string `json:"action,omitempty"`
	TimestampUTC      int64  `json:"timestamp_utc"` // epoch nanoseconds
	HostID            string `json:"host_id"`
	Hostname          string `json:"hostname"`
	SensorVersion     string `json:"sensor_version"`
	ProcessGUID       string `json:"process_guid"`
	PID               uint32 `json:"pid"`
	PPID              uint32 `json:"ppid"`
	ParentProcessGUID string `json:"parent_process_guid,omitempty"`
	ImagePath         string `json:"image_path,omitempty"`
	CommandLine       string `json:"command_line,omitempty"`
	ParentImagePath   string `json:"parent_image_path,omitempty"`
	User              string `json:"user,omitempty"`
	UserSID           string `json:"user_sid,omitempty"`
	IntegrityLevel    string `json:"integrity_level,omitempty"`
	SessionID         uint32 `json:"session_id,omitempty"`
	SignatureStatus   string `json:"signature_status,omitempty"`
	SHA256            string `json:"sha256,omitempty"`
	Tier              string `json:"tier,omitempty"` // 수집 등급(alert/core/context). 빈 값 = 과거 센서(하위 호환)
}

// Event 는 공통 필드 + 유형별 상세(Fields)를 담는다.
// 유형별 필드는 LOG_SCHEMA 3장을 따르며, gRPC 전환 시 oneof payload 로 대체된다.
type Event struct {
	Common EventCommon    `json:"common"`
	Fields map[string]any `json:"fields,omitempty"` // dst_ip, dst_port, domain, reg_key, target_image, logon_type, src_host ...
}

// EventBatch 는 센서가 한 번에 올리는 이벤트 묶음.
type EventBatch struct {
	Events  []Event `json:"events"`
	Dropped uint32  `json:"dropped,omitempty"`
}

// Heartbeat 는 센서 상태 보고 (30초 주기).
// tier_* 와 dropped_by_type 은 수집 등급제(COLLECTION_TIERS §5) 기동 후 누계.
// 과거 센서는 보내지 않으므로 0/빈 값이 하위 호환 기본이다.
type Heartbeat struct {
	HostID        string            `json:"host_id"`
	SensorVersion string            `json:"sensor_version"`
	DriverOK      bool              `json:"driver_ok"`
	QueueLen      int               `json:"queue_len"` // 등급제 센서는 미업로드 DB 행 수
	Dropped       uint64            `json:"dropped"`   // 드라이버 링 유실 + 저장소 유실 누계
	Isolated      bool              `json:"isolated"`
	TierAlert     uint64            `json:"tier_alert,omitempty"`
	TierCore      uint64            `json:"tier_core,omitempty"`
	TierContext   uint64            `json:"tier_context,omitempty"`
	TierDropped   uint64            `json:"tier_dropped,omitempty"`
	DroppedByType map[string]uint64 `json:"dropped_by_type,omitempty"` // 타입별 T3 건수
}

// CommandType 은 대응 명령 종류.
type CommandType string

const (
	CmdKillProcess  CommandType = "KILL_PROCESS"
	CmdCollectFile  CommandType = "COLLECT_FILE"
	CmdDeleteFile   CommandType = "DELETE_FILE"
	CmdBlockNetwork CommandType = "BLOCK_NETWORK"
	CmdIsolateHost  CommandType = "ISOLATE_HOST"
	CmdUnisolate    CommandType = "UNISOLATE_HOST"
)

// CommandState 는 명령 상태 머신 (프로토타입 표시와 일치).
type CommandState string

const (
	StateQueued  CommandState = "QUEUED"
	StateSent    CommandState = "SENT"
	StateAcked   CommandState = "ACKED"
	StateRunning CommandState = "RUNNING"
	StateDone    CommandState = "DONE"
	StateFailed  CommandState = "FAILED"
)

// Command 는 서버가 센서에 내리는 대응 명령.
type Command struct {
	CommandID       string            `json:"command_id"`
	Type            CommandType       `json:"type"`
	Args            map[string]string `json:"args,omitempty"` // pid, path, ip, port ...
	ServerSignature string            `json:"server_signature,omitempty"` // ed25519 (MVP 미구현)
	IssuedBy        string            `json:"issued_by"`
	IssuedAt        int64             `json:"issued_at"` // Unix epoch 초
	ThreatID        string            `json:"threat_id,omitempty"`
	HostID          string            `json:"host_id"`
	State           CommandState      `json:"state"`
}

// CommandResult 는 센서가 돌려주는 실행 결과.
// host_id/process_guid/rule_id 는 로컬 자동 대응 보고(command_id "LOCAL-…")에서만 온다 —
// 서버가 발행한 적 없는 명령이라 레코드를 새로 만들 때 필요한 식별 정보다.
type CommandResult struct {
	CommandID   string       `json:"command_id"`
	State       CommandState `json:"state"`
	Message     string       `json:"message,omitempty"`
	CompletedAt int64        `json:"completed_at,omitempty"`
	HostID      string       `json:"host_id,omitempty"`
	ProcessGUID string       `json:"process_guid,omitempty"`
	RuleID      string       `json:"rule_id,omitempty"`
}

// EnrollRequest / EnrollReply : 센서 최초 등록 (1회용 토큰 → 자격 발급).
type EnrollRequest struct {
	EnrollToken   string `json:"enroll_token"`
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	IP            string `json:"ip"`
	SensorVersion string `json:"sensor_version"`
}

type EnrollReply struct {
	HostID      string `json:"host_id"`
	AgentToken  string `json:"agent_token"` // MVP: 세션 토큰 (gRPC 전환 시 클라이언트 인증서)
	ServerKeyID string `json:"server_key_id,omitempty"`
}
