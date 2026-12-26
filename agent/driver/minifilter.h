// minifilter.h
// 파일 미니필터(FltRegisterFilter). create/write/delete/rename 수집 + Pre-Create 거부 훅.
#pragma once
#include <ntifs.h>
#include <fltKernel.h>

namespace pawprint {

// 미니필터 등록(FltRegisterFilter + FltStartFiltering). 성공 시 ctx->filter 설정.
NTSTATUS PawRegisterMinifilter(PDRIVER_OBJECT driverObject);

// 미니필터 해제(Unload 경로에서 명시 호출).
void PawUnregisterMinifilter();

// FilterUnload 콜백(미니필터 매니저가 호출).
NTSTATUS PawFilterUnload(FLT_FILTER_UNLOAD_FLAGS flags);

// DENY_FILE 명령 처리: Pre-Create 거부 목록에 경로를 추가한다(comm_port 가 호출).
NTSTATUS PawMinifilterAddDeny(const WCHAR* path);

}  // namespace pawprint
