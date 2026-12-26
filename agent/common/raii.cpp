// raii.cpp
// raii.h 에서 선언한 비상수(non-constexpr) 정적 멤버 정의.
#include "raii.h"

namespace pawprint {

// INVALID_HANDLE_VALUE 는 constexpr 로 초기화할 수 없어 여기서 정의한다.
const HANDLE FileHandleClosePolicy::INVALID = INVALID_HANDLE_VALUE;

}  // namespace pawprint
