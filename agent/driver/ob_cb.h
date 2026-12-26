// ob_cb.h
// ObRegisterCallbacks 등록/콜백. lsass 등 민감 프로세스 핸들 접근 감시.
#pragma once
#include <ntifs.h>

namespace pawprint {
NTSTATUS PawRegisterObCallbacks();
}  // namespace pawprint
