# Pawprint VM 접속 설정 — 예시
#
# 실제 설정은 같은 폴더의 vm-config.psd1 이며 저장소에 넣지 않는다(개인 환경 값).
# 파일이 없으면 PawVm.psm1 이 첫 실행에서 값을 물어 만든다: Initialize-PawVmConfig
# 비밀값(게스트 계정 비밀번호, VM 암호화 암호)은 이 파일에 적지 않는다 —
# Setup-VmAccess.ps1 이 %LOCALAPPDATA%\Pawprint\*.xml 에 DPAPI 로 저장한다.
@{
    # 타깃을 생략했을 때 쓰는 기본값
    DefaultTarget = 'stella'

    VmrunPath = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'

    # 자격증명 보관 폴더(환경변수 전개됨)
    CredDir = '%LOCALAPPDATA%\Pawprint'

    # 서버 API (센서 탐지 대조에 쓴다)
    ServerApi = 'http://10.0.0.20:8090'

    Targets = @{

        # 센서 테스트 VM. VMware 암호화 VM 이면 Encrypted = $true (vmrun 에 -vp 필요).
        stella = @{
            Kind        = 'windows'
            DisplayName = 'Windows 11 x64'
            Address     = '10.0.0.10'
            Vmx         = 'C:\VMs\Windows 11 x64\Windows 11 x64.vmx'
            Encrypted   = $true
            InstallDir  = 'C:\Program Files\Pawprint'
            DataDir     = 'C:\ProgramData\Pawprint'
            StagingDir  = 'C:\pawprint-staging'
        }

        # 두 번째 호스트 후보. Address 는 부팅 후 실측해 채운다.
        win10 = @{
            Kind        = 'windows'
            DisplayName = 'Windows 10 x64'
            Address     = ''
            Vmx         = 'C:\VMs\Windows 10 x64\Windows 10 x64.vmx'
            Encrypted   = $false
            InstallDir  = 'C:\Program Files\Pawprint'
            DataDir     = 'C:\ProgramData\Pawprint'
            StagingDir  = 'C:\pawprint-staging'
        }

        # Go 서버 VM. ssh 키 인증, sudo 는 사용자가 직접.
        server = @{
            Kind        = 'linux'
            DisplayName = 'EchoEDR-Server'
            Address     = '10.0.0.20'
            Vmx         = 'C:\VMs\Ubuntu 64-bit\Ubuntu 64-bit.vmx'
            Encrypted   = $false
            SshUser     = 'pawprint'
            SrcDir      = '~/pawprint-src'
            RunDir      = '~/pawprint'
            ServiceName = 'pawprint'
        }
    }
}
