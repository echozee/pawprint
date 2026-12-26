// process_cb.h
// 프로세스 생성/종료 알림(PsSetCreateProcessNotifyRoutineEx2) 등록/콜백.
#pragma once
#include <ntifs.h>

namespace pawprint {
// 프로세스 콜백 등록(DriverEntry 에서 호출). 전역 컨텍스트의 가드를 사용.
NTSTATUS PawRegisterProcessCallbacks();
}  // namespace pawprint
