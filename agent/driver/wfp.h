// wfp.h
// WFP 콜아웃(TCP connect/accept + UDP). 프로세스 매핑/원격 IP·포트 수집.
// BLOCK_NETWORK / ISOLATE 를 위한 필터 추가·삭제.
#pragma once
#include <ntifs.h>

namespace pawprint {

// WFP 엔진 등록 + 콜아웃/서브레이어/필터 설치.
NTSTATUS PawRegisterWfp(PDEVICE_OBJECT deviceObject);

// WFP 해제(Unload 경로).
void PawUnregisterWfp();

// 진단: 마지막으로 시도한 WFP 등록 세부 단계(1=BFE 구독, 2=엔진 오픈, 3=트랜잭션, 4=서브레이어,
// 5=connect FwpsCalloutRegister, 6=connect FwpmCalloutAdd, 7=connect FwpmFilterAdd,
// 8/9/10=accept 동일 순서, 11=커밋). DriverEntry 실패 기록용.
ULONG PawWfpLastStep();

// 명령 처리: 전체 아웃바운드 차단 토글(BLOCK_NETWORK).
NTSTATUS PawWfpSetNetworkBlock(bool enable);

// 명령 처리: 호스트 격리 토글(서버 허용 목록 외 전부 차단).
NTSTATUS PawWfpSetIsolation(bool enable);

}  // namespace pawprint
