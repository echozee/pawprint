// driver_entry.h
// DriverEntry/Unload, 전역 드라이버 컨텍스트, 등록 오케스트레이션.
// 모든 커널 객체는 PawDriverContext 내부의 RAII 가드가 소유하여 언로드 시 역순 해제된다.
#pragma once

#include <ntifs.h>
#include <fltKernel.h>
#include "event_format.h"
#include "ringbuffer.h"
#include "kernel_raii.h"
#include "thread_cb.h"   // InitialThreadTable

// 커널 헤더(ntddk/ntifs)에는 프로세스 접근 마스크가 없어 여기서 정의한다(winnt.h 값과 동일).
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE         (0x0001)
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ           (0x0010)
#endif
#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION (0x0400)
#endif

namespace pawprint {

// 드라이버 전역 컨텍스트. 단일 인스턴스. 모든 등록 쿠키/핸들을 RAII 로 보관한다.
struct PawDriverContext {
    PDRIVER_OBJECT driverObject = nullptr;
    PDEVICE_OBJECT deviceObject = nullptr;   // 레지스트리 콜백/Ob 용 디바이스

    RingBuffer ring;                         // 공유 링버퍼(RAII)

    // 각 콜백 등록 가드(RAII). 선언 순서 = 생성 순서, 소멸은 역순.
    ProcessNotifyGuard   processGuard;
    ThreadNotifyGuard    threadGuard;
    ImageNotifyGuard     imageGuard;
    RegistryCallbackGuard registryGuard;
    ObCallbackGuard      obGuard;

    // 미니필터 핸들(FltRegisterFilter 결과). RAII 소멸은 Unload 에서 명시 처리.
    PFLT_FILTER filter = nullptr;

    // 통신 포트(이벤트 up / 명령 down). FltPortGuard 로 소유.
    FltPortGuard eventServerPort;
    FltPortGuard commandServerPort;
    PFLT_PORT    clientEventPort = nullptr;    // 연결된 서비스(이벤트)
    PFLT_PORT    clientCommandPort = nullptr;  // 연결된 서비스(명령)

    // 자식 프로세스 초기 스레드 억제 대기표(프로세스 콜백이 쓰고 스레드 콜백이 소비).
    InitialThreadTable initialThreads;

    // 격리/차단 상태(WFP 필터가 참조).
    volatile LONG isolated = 0;     // 1 이면 호스트 격리 중
    volatile LONG networkBlocked = 0;

    // 서버 허용 IP(격리 중에도 통신 유지). 설정은 명령으로 갱신.
    unsigned char allowedServerAddr[16] = {0};
    unsigned short allowedServerPort = 0;
};

// 전역 컨텍스트 접근자(단일 인스턴스).
PawDriverContext* PawCtx();

// ── 공용 레코드 헬퍼(각 콜백이 사용) ───────────────────────────────────────

// 레코드 헤더를 0 초기화하고 공통 필드(버전/크기/타입/시각)를 채운다.
void PawInitRecord(PAW_EVENT_RECORD* record, PAW_EVENT_TYPE type);

// UNICODE_STRING 을 WCHAR 고정 버퍼에 안전 복사(버퍼 크기 명시적 체크, 널 종단).
// 잘리면 truncated=true. 항상 널 종단 보장.
void PawCopyUnicodeToBuffer(const UNICODE_STRING* src, WCHAR* dest, ULONG destWchars,
                            bool* truncated);

// 레코드를 링버퍼에 넣고 서비스에 통지. 우선순위는 eventType 으로 결정.
NTSTATUS PawEmit(PAW_EVENT_RECORD* record);

// ── 프로세스 메타 조회 헬퍼(PASSIVE_LEVEL 전용, 실패해도 치명적 아님) ──────

// pid 의 이미지 경로(NT 경로)를 dest 에 복사. 실패 시 빈 문자열. 잘리면 truncated=true.
void PawFillProcessImageByPid(HANDLE pid, WCHAR* dest, ULONG destWchars, bool* truncated);

// 프로세스 기본 토큰의 사용자 SID 를 "S-1-5-..." 문자열로 dest 에 복사. 실패 시 빈 문자열.
void PawFillProcessUserSid(PEPROCESS process, WCHAR* dest, ULONG destWchars, bool* truncated);

// 프로세스 기본 토큰의 무결성 레벨 RID(PAW_INTEGRITY_*). 실패 시 PAW_INTEGRITY_UNKNOWN(0).
unsigned int PawQueryProcessIntegrityLevel(PEPROCESS process);

}  // namespace pawprint

// WDK 요구: C 링키지 진입점.
EXTERN_C_START
DRIVER_INITIALIZE DriverEntry;
EXTERN_C_END
