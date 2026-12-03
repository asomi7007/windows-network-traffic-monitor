# Windows 네트워크 사용량 모니터

Windows 11 PC에서 프로세스별 TCP/UDP 네트워크 사용량을 확인하는 WinForms 앱입니다. 테더링 중 데이터 사용량이 많은 프로세스를 찾는 데 사용할 수 있습니다.

## 주요 기능

- 프로세스별 송신량, 수신량, 합계와 현재 전송 속도 표시
- 알림 영역(시스템 트레이)에 업로드/다운로드 속도 표시, 고사용량 프로세스 감지 시 아이콘을 빨간색으로 변경
- 창을 닫거나 최소화해도 트레이에서 계속 실행하며, 아이콘 더블클릭으로 창 복원
- 프로세스별 원격 IP 주소 및 연결 상세 표시
- 실행 파일에 기록된 설명과 일부 자주 쓰는 프로그램의 용도 표시
- 선택한 프로세스의 실행 파일 위치 열기
- 현재 집계 내역을 CSV로 저장
- 선택한 프로세스 종료: 먼저 정상 종료를 요청하고, 강제 종료는 별도 확인 후 선택
- 선택한 실행 파일을 지정 SSID 또는 Windows 종량제 연결에서 Windows 방화벽으로 차단하고, 프로세스와 해당 프로세스가 호스팅하는 서비스를 정지하는 작업 스케줄러 규칙 등록
- 등록된 네트워크 규칙 확인 및 제거
- 트래픽 집계 일시정지, 추적 중지, 통계 초기화

## 실행

게시된 실행 파일은 .NET 8 Windows Desktop Runtime이 설치된 Windows x64 환경에서 실행합니다. 앱은 커널 ETW 네트워크 이벤트를 읽기 위해 관리자 권한을 요청합니다.

1. `NetMon.exe`를 실행합니다.
2. Windows 사용자 계정 컨트롤 창이 나타나면 실행을 허용합니다.
3. 프로세스별 사용량을 확인하고, 필요한 행을 선택해 상단 버튼을 사용합니다.

트레이 아이콘은 전체 업로드/다운로드 속도를 표시합니다. 단일 프로세스가 초당 3 MiB 이상을 3초 연속 전송하면 아이콘 배경이 빨간색으로 바뀌며, 이는 약 1 GiB를 5분 42초 만에 전송할 수 있는 속도입니다. 창의 닫기/최소화는 트레이로 숨기며, 완전히 종료하려면 트레이 아이콘 우클릭 메뉴에서 **종료**를 선택합니다.

프로세스 종료는 저장하지 않은 작업을 잃을 수 있습니다. 정상 종료 요청 후에도 프로세스가 남아 있으면 강제 종료 여부를 다시 묻습니다. 일부 Windows 핵심 프로세스와 서비스 호스트, 모니터 자신은 종료할 수 없도록 보호합니다.

### 테더링 차단 규칙

1. 트래픽 목록에서 대상 프로세스를 선택하고 **테더링 차단 등록**을 누릅니다.
2. 확인 창에서 실행 파일 경로와 종료 동작을 확인합니다. 현재 연결된 Wi-Fi/테더링의 SSID는 자동으로 규칙에 저장됩니다. 이미 같은 실행 파일 경로가 등록되어 있으면 오류 대신 기존 규칙을 안내합니다. 등록을 승인하면 같은 실행 파일 경로를 사용하는 프로세스는 모두 대상이 됩니다.
3. 저장된 SSID 중 하나에 연결했거나 Windows 데이터 통신 연결이면 등록 직후와 이후 감시 중에 Windows 방화벽의 송·수신 차단 규칙을 적용하고, 해당 실행 파일의 프로세스 및 그 프로세스가 호스팅하는 서비스를 정지합니다. 네트워크 이벤트와 사용자 로그온 때 작업이 시작되며, NetMon 화면을 닫아도 작업은 계속 실행됩니다.
4. 차단 조건이 해제되면 방화벽 규칙을 제거하고 정책으로 정지한 서비스를 복구합니다. 서비스가 아닌 프로세스는 규칙이 직접 종료한 경우에 한해 EXE를 한 번 다시 실행합니다. 원래 명령행 인수, 창 상태, 열려 있던 파일이나 저장하지 않은 작업은 복원되지 않습니다.
5. 다른 테더링 장비도 등록하려면 해당 장비에 연결한 뒤 **차단 규칙 관리**에서 규칙을 선택하고 **현재 테더링 SSID 추가**를 누릅니다. 이전 버전의 규칙은 처음 불러올 때 현재 연결된 SSID 목록 형식으로 변환됩니다. 규칙을 제거하면 방화벽 차단과 정책으로 정지한 서비스/프로세스를 복구합니다.

규칙 파일과 작업은 관리자 권한으로 `%ProgramData%\NetMon\Rules`에 만들어집니다. 방화벽 차단 규칙도 Windows 방화벽에 저장되며, 각 규칙의 로그는 같은 폴더의 `.log` 파일에 기록됩니다. Windows에서 종량제 연결 상태를 읽지 못하면 오류를 로그에 남기고 해당 상태를 종량제가 아닌 것으로 처리합니다(실패 시 차단하지 않는 방식). 이 경우 지정 SSID 감지는 별도로 계속 동작합니다. 보호 작업은 사용자 로그온 후 실행되며 NetMon 화면을 닫아도 계속 감시하지만, 사용자 로그온 전의 네트워크 사용까지 차단하는 시스템 서비스는 아닙니다. 작업 스케줄러의 네트워크 이벤트 로그가 비활성화되어 있거나 작업이 실행되지 않으면 차단이 늦어질 수 있습니다. 서비스 정지/복구는 대상 실행 파일을 직접 호스팅하는 서비스에 한정됩니다.

## 빌드

.NET 8 SDK와 Windows 데스크톱 개발 구성 요소가 필요합니다.

```powershell
dotnet restore .\NetMon\NetMon.csproj
dotnet build .\NetMon\NetMon.csproj --configuration Release
```

Windows x64용 단일 파일 게시:

```powershell
dotnet publish .\NetMon\NetMon.csproj `
  --configuration Release `
  --runtime win-x64 `
  --self-contained false `
  -p:PublishSingleFile=true `
  --output .\release
```

### 작은 단일 실행 파일

Windows 11 기본 구성 요소인 .NET Framework 4.8을 대상으로 한 별도 프로젝트는 `NetMon.SingleFile`에 있습니다. C++/Win32는 더 작고 빠르게 만들 수 있지만 ETW·화면·규칙 관리 기능을 다시 구현해야 하므로, 기능을 유지하면서 배포 크기를 줄이는 선택으로 .NET Framework 4.8과 Costura 병합을 사용합니다. 이 파일은 .NET Framework 4.8이 설치된 Windows에서만 실행되며, 추가 DLL 없이 실행되도록 게시합니다.

```powershell
dotnet publish .\NetMon.SingleFile\NetMon.SingleFile.csproj `
  --configuration Release `
  --output .\NetMon.SingleFile\publish `
  -p:MSBuildEnableWorkloadResolver=false
New-Item -ItemType Directory -Force .\release-single | Out-Null
Copy-Item .\NetMon.SingleFile\publish\NetMon.exe .\release-single\NetMon.exe -Force
```

최종 배포 파일은 `release-single\NetMon.exe` 하나입니다. `NetMon.SingleFile\publish`는 빌드 중간 출력이며 배포할 필요가 없습니다.

## 측정 범위와 주의사항

- ETW가 보고하는 프로세스별 TCP/UDP 이벤트의 바이트를 추적합니다. 패킷 내용은 저장하거나 분석하지 않습니다.
- 표시되는 값은 앱이 추적을 시작한 뒤 관찰한 값이며, 통신사 과금량과 정확히 일치하지 않을 수 있습니다.
- 프로세스 설명은 실행 파일의 버전 정보 또는 앱 내부의 자주 쓰는 프로그램 목록을 사용합니다. 설명이 없거나 접근이 제한된 프로세스는 정확한 용도를 판별하지 못할 수 있습니다.
- `svchost.exe`는 여러 Windows 서비스가 함께 사용할 수 있어, 실행 파일 이름만으로 개별 서비스의 트래픽을 구분하지 못합니다.
- CSV에는 프로세스 이름, PID, 원격 주소 및 전송량이 포함될 수 있습니다. 저장한 CSV를 공유하거나 저장소에 추가할 때 내용을 확인하세요.

## 프로젝트 구조

- `NetMon\MainForm.cs` — 화면, ETW 추적 및 프로세스별 집계
- `NetMon\Program.cs` — Windows Forms 시작 코드
- `NetMon\NetMon.csproj` — .NET 대상과 TraceEvent 의존성
- `NetMon\app.manifest` — 관리자 권한 실행 설정
