// comm_port.h
// FltCreateCommunicationPort: 이벤트 up-channel + 명령 down-channel.
// 서비스 연결 시 링버퍼 공유 섹션/이벤트 핸들을 전달한다.
#pragma once
#include <ntifs.h>
#include <fltKernel.h>
#include "event_format.h"

namespace pawprint {

// 통신 포트 2개(이벤트/명령) 생성. filter 는 FltRegisterFilter 결과.
NTSTATUS PawCreateCommunicationPorts(PFLT_FILTER filter);

// 통신 포트 해제(Unload 경로).
void PawCloseCommunicationPorts();

// 명령 메시지를 해석해 실제 동작으로 디스패치(wfp/프로세스 종료/파일 거부).
// comm_port 의 MessageNotify 콜백에서 호출.
NTSTATUS PawDispatchCommand(const PAW_COMMAND_MSG* msg, PAW_COMMAND_REPLY* reply);

}  // namespace pawprint
