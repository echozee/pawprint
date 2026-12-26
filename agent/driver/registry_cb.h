// registry_cb.h
// 레지스트리 콜백(CmRegisterCallbackEx) 등록/콜백. Run 키·서비스·IFEO 감시.
#pragma once
#include <ntifs.h>

namespace pawprint {
NTSTATUS PawRegisterRegistryCallbacks();
}  // namespace pawprint
