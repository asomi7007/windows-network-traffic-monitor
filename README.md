# Windows 네트워크 사용량 모니터

Windows 11 PC에서 프로세스별 TCP/UDP 네트워크 사용량을 확인하는 WinForms 앱입니다. 테더링 중 데이터 사용량이 많은 프로세스를 찾는 데 사용할 수 있습니다.

## 주요 기능

- 프로세스별 송신량, 수신량, 합계와 현재 전송 속도 표시
- 프로세스별 원격 IP 주소 및 연결 상세 표시
- 실행 파일에 기록된 설명과 일부 자주 쓰는 프로그램의 용도 표시
- 선택한 프로세스의 실행 파일 위치 열기
- 현재 집계 내역을 CSV로 저장
- 선택한 프로세스 종료: 먼저 정상 종료를 요청하고, 강제 종료는 별도 확인 후 선택
- 트래픽 집계 일시정지, 추적 중지, 통계 초기화

## 실행

게시된 실행 파일은 .NET 8 Windows Desktop Runtime이 설치된 Windows x64 환경에서 실행합니다. 앱은 커널 ETW 네트워크 이벤트를 읽기 위해 관리자 권한을 요청합니다.

1. `NetMon.exe`를 실행합니다.
2. Windows 사용자 계정 컨트롤 창이 나타나면 실행을 허용합니다.
3. 프로세스별 사용량을 확인하고, 필요한 행을 선택해 상단 버튼을 사용합니다.

프로세스 종료는 저장하지 않은 작업을 잃을 수 있습니다. 정상 종료 요청 후에도 프로세스가 남아 있으면 강제 종료 여부를 다시 묻습니다. 일부 Windows 핵심 프로세스와 서비스 호스트, 모니터 자신은 종료할 수 없도록 보호합니다.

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
