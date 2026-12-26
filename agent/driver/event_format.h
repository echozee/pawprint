// event_format.h
// 커널 드라이버가 생성하여 링버퍼로 유저모드 서비스에 전달하는 "패킹된" 이벤트 레코드.
// 이 헤더는 커널(ntddk)과 유저모드(windows.h) 양쪽에서 포함되므로 STL 을 쓰지 않고
// 고정 크기 버퍼 + 길이 필드로만 구성한다. 서비스가 이를 LOG_SCHEMA 계약 JSON 으로 변환한다.
//
// 설계 원칙:
//  - 고정 크기 레코드(가변 길이 payload 는 서비스단 집계 전까지 단순화). 버퍼 크기는 명시적 상수.
//  - 문자열은 WCHAR 고정 버퍼 + 널 종단. 초과 시 드라이버가 잘라서(truncate) 담고 플래그 설정.
//  - 모든 값은 리틀엔디안 x64 기준. #pragma pack 으로 패딩 제거.
#pragma once

#ifdef _KERNEL_MODE
#include <ntifs.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

// 버전(스키마 변경 시 증가). 서비스는 version 불일치 레코드를 거부한다.
//  v1: 초기 포맷.
//  v2: 헤더 끝에 integrityLevel 추가. process_create 에서 userSid/parentImagePath 를 커널이 채움.
#define PAW_EVENT_FORMAT_VERSION 2u

// integrityLevel 값(토큰 무결성 SID 의 마지막 RID). 0 은 "미조회".
#define PAW_INTEGRITY_UNKNOWN    0x0000u
#define PAW_INTEGRITY_UNTRUSTED  0x0000u  // SECURITY_MANDATORY_UNTRUSTED_RID 와 같지만 0 은 미조회로 쓴다
#define PAW_INTEGRITY_LOW        0x1000u
#define PAW_INTEGRITY_MEDIUM     0x2000u
#define PAW_INTEGRITY_HIGH       0x3000u
#define PAW_INTEGRITY_SYSTEM     0x4000u
#define PAW_INTEGRITY_PROTECTED  0x5000u

// 문자열 버퍼 상한(WCHAR 개수, 널 포함). 초과분은 잘린다.
#define PAW_MAX_PATH_WCHARS      520u
#define PAW_MAX_CMDLINE_WCHARS   2048u
#define PAW_GUID_WCHARS          40u    // "{...}" 형식
#define PAW_MAX_SID_WCHARS       132u
#define PAW_SHA256_HEX_CHARS     65u    // 64 hex + 널(서비스가 채움)
#define PAW_MAX_NAME_WCHARS      256u   // 레지스트리 값명/파이프명/도메인 등

// 레코드 플래그.
#define PAW_FLAG_TRUNCATED       0x00000001u  // 문자열 일부가 잘림
#define PAW_FLAG_REMOTE_THREAD   0x00000002u  // creator pid != target pid
#define PAW_FLAG_SIGNED          0x00000004u  // 이미지 서명 존재(커널 1차 판단)

// event_type 번호(LOG_SCHEMA §5.1 과 정렬. 서비스가 문자열로 매핑).
typedef enum _PAW_EVENT_TYPE {
    PawEvtProcessCreate    = 1,
    PawEvtProcessTerminate = 5,
    PawEvtThreadCreate     = 8,
    PawEvtImageLoad        = 7,
    PawEvtFileEvent        = 11,
    PawEvtRegistryEvent    = 12,
    PawEvtNetworkConnect   = 3,
    PawEvtProcessAccess    = 10,
    PawEvtNamedPipe        = 17,
    // (dns/wmi/script/auth/service/task 는 유저모드 ETW 수집기가 생성)
} PAW_EVENT_TYPE;

// signature_status 코드(서비스가 문자열 enum 으로 매핑).
typedef enum _PAW_SIG_STATUS {
    PawSigUnchecked  = 0,
    PawSigValid      = 1,
    PawSigExpired    = 2,
    PawSigRevoked    = 3,
    PawSigUnsigned   = 4,
    PawSigDistrusted = 5,
    PawSigError      = 6,
} PAW_SIG_STATUS;

// file_operation 코드.
typedef enum _PAW_FILE_OP {
    PawFileCreate = 0,
    PawFileWrite  = 1,
    PawFileDelete = 2,
    PawFileRename = 3,
} PAW_FILE_OP;

// registry_operation 코드.
typedef enum _PAW_REG_OP {
    PawRegCreateKey = 0,
    PawRegDeleteKey = 1,
    PawRegSetValue  = 2,
    PawRegRename    = 3,
} PAW_REG_OP;

#pragma pack(push, 1)

// 공통 헤더(모든 레코드 선두에 위치).
typedef struct _PAW_EVENT_HEADER {
    unsigned int   version;          // = PAW_EVENT_FORMAT_VERSION
    unsigned int   totalSize;        // 레코드 전체 바이트 수(PAW_EVENT_RECORD)
    unsigned int   eventType;        // PAW_EVENT_TYPE
    unsigned int   flags;            // PAW_FLAG_*
    long long      timestampUtc;     // 100ns(FILETIME) → 서비스가 ns 로 변환
    unsigned int   pid;
    unsigned int   ppid;
    unsigned int   sessionId;
    unsigned int   signatureStatus;  // PAW_SIG_STATUS
    WCHAR          processGuid[PAW_GUID_WCHARS];
    WCHAR          parentProcessGuid[PAW_GUID_WCHARS];
    WCHAR          imagePath[PAW_MAX_PATH_WCHARS];
    WCHAR          parentImagePath[PAW_MAX_PATH_WCHARS];
    WCHAR          commandLine[PAW_MAX_CMDLINE_WCHARS];
    WCHAR          userSid[PAW_MAX_SID_WCHARS];
    // v2: 토큰 무결성 레벨 RID(PAW_INTEGRITY_*). process_create 만 채우고 그 외는 0(미조회).
    unsigned int   integrityLevel;
    // sha256 는 커널에서 비우고(PawSigUnchecked), 서비스 enrich 단계에서 채운다.
} PAW_EVENT_HEADER;

// 타입별 상세 페이로드(union).
typedef struct _PAW_PROCESS_TERMINATE {
    int exitCode;
} PAW_PROCESS_TERMINATE;

typedef struct _PAW_THREAD_CREATE {
    unsigned int sourcePid;          // 스레드를 만든 프로세스
    unsigned int targetPid;          // 스레드가 생성된 대상
    unsigned int newThreadId;
    unsigned long long startAddress;
    WCHAR targetImagePath[PAW_MAX_PATH_WCHARS];
} PAW_THREAD_CREATE;

typedef struct _PAW_IMAGE_LOAD {
    unsigned long long imageBase;
    unsigned long long imageSize;
    WCHAR modulePath[PAW_MAX_PATH_WCHARS];
} PAW_IMAGE_LOAD;

typedef struct _PAW_FILE_EVENT {
    unsigned int fileOperation;      // PAW_FILE_OP
    unsigned long long fileSize;
    WCHAR filePath[PAW_MAX_PATH_WCHARS];
    WCHAR oldFilePath[PAW_MAX_PATH_WCHARS];  // rename 전 경로
} PAW_FILE_EVENT;

typedef struct _PAW_REGISTRY_EVENT {
    unsigned int registryOperation;  // PAW_REG_OP
    WCHAR registryKeyPath[PAW_MAX_PATH_WCHARS];
    WCHAR registryValueName[PAW_MAX_NAME_WCHARS];
    WCHAR registryValueData[PAW_MAX_NAME_WCHARS];
} PAW_REGISTRY_EVENT;

typedef struct _PAW_NETWORK_CONNECT {
    unsigned char  protocol;         // 6=TCP, 17=UDP
    unsigned char  direction;        // 0=outbound, 1=inbound
    unsigned short srcPort;
    unsigned short dstPort;
    unsigned short addrFamily;       // AF_INET=2, AF_INET6=23
    unsigned char  srcAddr[16];      // IPv4 는 앞 4바이트 사용
    unsigned char  dstAddr[16];
} PAW_NETWORK_CONNECT;

typedef struct _PAW_PROCESS_ACCESS {
    unsigned int sourcePid;
    unsigned int targetPid;
    unsigned int grantedAccess;      // 접근 마스크
    WCHAR targetImagePath[PAW_MAX_PATH_WCHARS];
} PAW_PROCESS_ACCESS;

typedef struct _PAW_NAMED_PIPE {
    unsigned int pipeOperation;      // 0=create, 1=connect
    WCHAR pipeName[PAW_MAX_PATH_WCHARS];
} PAW_NAMED_PIPE;

// 전체 레코드 = 헤더 + union(타입별).
typedef struct _PAW_EVENT_RECORD {
    PAW_EVENT_HEADER header;
    union {
        PAW_PROCESS_TERMINATE processTerminate;
        PAW_THREAD_CREATE     threadCreate;
        PAW_IMAGE_LOAD        imageLoad;
        PAW_FILE_EVENT        fileEvent;
        PAW_REGISTRY_EVENT    registryEvent;
        PAW_NETWORK_CONNECT   networkConnect;
        PAW_PROCESS_ACCESS    processAccess;
        PAW_NAMED_PIPE        namedPipe;
    } u;
} PAW_EVENT_RECORD;

#pragma pack(pop)

// ── 유저↔커널 명령(comm port 하향 채널) ───────────────────────────────────

// 서비스 → 드라이버 명령 코드.
typedef enum _PAW_CMD_CODE {
    PawCmdNone           = 0,
    PawCmdBlockNetwork   = 1,  // 특정 프로세스/IP 아웃바운드 차단
    PawCmdUnblockNetwork = 2,
    PawCmdIsolateHost    = 3,  // 서버 허용 목록 외 전부 차단
    PawCmdUnisolateHost  = 4,
    PawCmdKillProcess    = 5,  // 유저모드 실패 시 폴백 종료
    PawCmdDenyFile       = 6,  // Pre-Create 거부 목록 추가(삭제/실행 차단)
} PAW_CMD_CODE;

#pragma pack(push, 1)
typedef struct _PAW_COMMAND_MSG {
    unsigned int command;            // PAW_CMD_CODE
    unsigned int targetPid;          // KILL/BLOCK 대상(선택)
    unsigned int dstPort;            // BLOCK 대상 포트(선택)
    unsigned char dstAddr[16];       // BLOCK 대상 IP(선택)
    WCHAR path[PAW_MAX_PATH_WCHARS]; // DENY_FILE 대상 경로(선택)
} PAW_COMMAND_MSG;

// 드라이버 → 서비스 명령 응답.
typedef struct _PAW_COMMAND_REPLY {
    unsigned int status;             // 0=성공, 그 외 NTSTATUS 하위코드
} PAW_COMMAND_REPLY;
#pragma pack(pop)

// 공유 링버퍼 헤더(섹션 선두). 커널(생산자)과 유저(소비자)가 공유하므로 여기 둔다.
#pragma pack(push, 8)
typedef struct _PAW_RING_HEADER {
    volatile LONG64 head;        // 다음 쓰기 슬롯 인덱스(생산자 전용 증가)
    volatile LONG64 tail;        // 다음 읽기 슬롯 인덱스(소비자 전용 증가)
    volatile LONG64 dropped;     // 누적 드롭 수
    ULONG slotCount;             // 슬롯 개수(2의 거듭제곱)
    ULONG slotSize;              // = sizeof(PAW_EVENT_RECORD)
    ULONG headerVersion;         // = PAW_EVENT_FORMAT_VERSION
    ULONG reserved;
} PAW_RING_HEADER;
#pragma pack(pop)

// 이벤트 포트 요청 코드(서비스 → 드라이버).
typedef enum _PAW_PORT_REQUEST {
    PawReqGetRingHandles = 1,  // 공유 섹션/통지 이벤트 핸들 획득
} PAW_PORT_REQUEST;

#pragma pack(push, 1)
// 이벤트 포트 요청 메시지.
typedef struct _PAW_PORT_REQUEST_MSG {
    unsigned int request;  // PAW_PORT_REQUEST
} PAW_PORT_REQUEST_MSG;

// 링버퍼 핸들 응답(서비스가 MapViewOfFile/WaitForSingleObject 에 사용).
typedef struct _PAW_RING_HANDLES {
    void*        sectionHandle;  // 유저 프로세스로 복제된 섹션 핸들
    void*        eventHandle;    // 유저 프로세스로 복제된 통지 이벤트 핸들
    unsigned int totalSize;      // 섹션 전체 바이트 수
    unsigned int slotCount;      // 슬롯 개수
} PAW_RING_HANDLES;
#pragma pack(pop)

// 통신 포트 이름(서비스가 FilterConnectCommunicationPort 로 연결).
#define PAW_EVENT_PORT_NAME   L"\\PawEventPort"
#define PAW_COMMAND_PORT_NAME L"\\PawCommandPort"
