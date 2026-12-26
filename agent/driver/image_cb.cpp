// image_cb.cpp
// PsSetLoadImageNotifyRoutineEx 콜백. 이미지/드라이버 로드 + signed 플래그 1차 판단.
#include "image_cb.h"
#include "driver_entry.h"

namespace pawprint {

static void ImageNotifyRoutine(PUNICODE_STRING fullImageName, HANDLE processId,
                               PIMAGE_INFO imageInfo) {
    if (imageInfo == nullptr) {
        return;  // 에러 처리
    }

    PAW_EVENT_RECORD* rec = reinterpret_cast<PAW_EVENT_RECORD*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PAW_EVENT_RECORD), 'IwaP'));
    if (rec == nullptr) {
        return;
    }

    PawInitRecord(rec, PawEvtImageLoad);
    rec->header.pid = HandleToUlong(processId);

    bool truncated = false;
    PawCopyUnicodeToBuffer(fullImageName, rec->u.imageLoad.modulePath,
                           PAW_MAX_PATH_WCHARS, &truncated);
    if (truncated) rec->header.flags |= PAW_FLAG_TRUNCATED;

    rec->u.imageLoad.imageBase = reinterpret_cast<unsigned long long>(imageInfo->ImageBase);
    rec->u.imageLoad.imageSize = imageInfo->ImageSize;

    // IMAGE_INFO_EX 확장이 있으면 추가 메타 사용 가능. 서명 여부는 커널에서 완전한
    // Authenticode 검증이 불가하므로, 1차 신호만 설정하고 최종 검증은 서비스(WinVerifyTrust)로.
    // imageInfo->ImageSignatureLevel 이 세팅된 커널에서는 그 값을 이용할 수 있다.
    // SE_SIGNING_LEVEL_UNCHECKED(0)=미검사, SE_SIGNING_LEVEL_UNSIGNED(1)=서명 없음 확인.
    // "!= 0" 으로 보면 서명 없는 이미지(1)가 서명된 것으로 뒤집히므로 UNSIGNED 초과만 서명으로 본다.
    if (imageInfo->ImageSignatureLevel > SE_SIGNING_LEVEL_UNSIGNED ||
        imageInfo->ImageSignatureType != 0) {
        rec->header.flags |= PAW_FLAG_SIGNED;
        rec->header.signatureStatus = (unsigned int)PawSigValid;  // 잠정(서비스가 확정)
    } else {
        rec->header.signatureStatus = (unsigned int)PawSigUnchecked;
    }

    // LOG_SCHEMA 가이드: ImageLoad 는 very high 볼륨 → Sampled 우선순위로 드롭 대상.
    PawEmit(rec);
    ExFreePoolWithTag(rec, 'IwaP');
}

NTSTATUS PawRegisterImageCallbacks() {
    return PawCtx()->imageGuard.Register(
        reinterpret_cast<PLOAD_IMAGE_NOTIFY_ROUTINE>(&ImageNotifyRoutine));
}

}  // namespace pawprint
