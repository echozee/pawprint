// image_cb.h
// 이미지 로드 알림(PsSetLoadImageNotifyRoutineEx) 등록/콜백. signed 플래그 포함.
#pragma once
#include <ntifs.h>

namespace pawprint {
NTSTATUS PawRegisterImageCallbacks();
}  // namespace pawprint
