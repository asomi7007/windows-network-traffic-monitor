using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace NetMon;

internal readonly record struct ConnectionKey(int ProcessId, string Protocol, int LocalPort, string RemoteAddress);

internal sealed class Traffic
{
    public long Sent;
    public long Received;
}

public sealed class MainForm : Form
{
    private readonly object _gate = new();
    private readonly Dictionary<ConnectionKey, Traffic> _traffic = new();
    private readonly Dictionary<int, string> _processNames = new();
    private readonly Dictionary<(int Pid, string ProcessName), string> _processDescriptions = new();
    private static readonly Dictionary<string, string> KnownDescriptions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["chrome"] = "Google Chrome 웹 브라우저",
        ["msedge"] = "Microsoft Edge 웹 브라우저",
        ["firefox"] = "Firefox 웹 브라우저",
        ["OneDrive"] = "Microsoft 클라우드 파일 동기화",
        ["Teams"] = "Microsoft Teams 메신저·회의",
        ["OUTLOOK"] = "Microsoft Outlook 메일·일정",
        ["WINWORD"] = "Microsoft Word 문서 편집기",
        ["EXCEL"] = "Microsoft Excel 스프레드시트",
        ["POWERPNT"] = "Microsoft PowerPoint 프레젠테이션",
        ["steam"] = "Steam 게임 플랫폼·게임 업데이트",
        ["Discord"] = "Discord 메신저·음성 채팅",
        ["Code"] = "Visual Studio Code 개발 편집기",
        ["devenv"] = "Microsoft Visual Studio 개발 환경",
        ["python"] = "Python 프로그램 실행기",
        ["pythonw"] = "Python 프로그램 실행기",
        ["powershell"] = "Windows PowerShell 명령·스크립트 실행기",
        ["pwsh"] = "PowerShell 명령·스크립트 실행기",
        ["svchost"] = "Windows 서비스 호스트 (여러 서비스가 함께 실행될 수 있음)",
        ["MsMpEng"] = "Microsoft Defender 바이러스 백신",
        ["SearchIndexer"] = "Windows 검색 인덱서"
    };
    private readonly Label _summary = new();
    private readonly DataGridView _grid = new();
    private readonly Button _captureButton = new() { Text = "추적 중지", AutoSize = true };
    private readonly Button _pauseButton = new() { Text = "일시정지", AutoSize = true };
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 1000 };
    private TraceEventSession _session;
    private long _lastTotal;
    private DateTime _lastRefresh = DateTime.UtcNow;
    private volatile bool _captureActive;
    private volatile bool _paused;

    public MainForm()
    {
        Text = "네트워크 사용량 모니터";
        Width = 1100;
        Height = 680;
        MinimumSize = new Size(850, 450);
        StartPosition = FormStartPosition.CenterScreen;

        var bar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 76,
            Padding = new Padding(8),
            WrapContents = true
        };
        _summary.AutoSize = true;
        _summary.Font = new Font("Segoe UI", 10, FontStyle.Bold);

        _captureButton.Click += (_, _) =>
        {
            if (_captureActive) StopCapture();
            else StartCapture();
        };
        _pauseButton.Click += (_, _) =>
        {
            _paused = !_paused;
            _pauseButton.Text = _paused ? "집계 재개" : "일시정지";
        };

        var reset = new Button { Text = "통계 초기화", AutoSize = true };
        reset.Click += (_, _) =>
        {
            lock (_gate) _traffic.Clear();
            _lastTotal = 0;
            _lastRefresh = DateTime.UtcNow;
        };
        var details = new Button { Text = "연결 상세", AutoSize = true };
        details.Click += (_, _) => ShowConnectionDetails();
        var openLocation = new Button { Text = "프로세스 위치", AutoSize = true };
        openLocation.Click += (_, _) => OpenProcessLocation();
        var terminate = new Button { Text = "프로세스 종료", AutoSize = true };
        terminate.Click += (_, _) => StopSelectedProcess();
        var registerTetheringRule = new Button { Text = "테더링 차단 등록", AutoSize = true };
        registerTetheringRule.Click += (_, _) => RegisterTetheringRuleForSelectedProcess();
        var manageTetheringRules = new Button { Text = "차단 규칙 관리", AutoSize = true };
        manageTetheringRules.Click += (_, _) => ManageTetheringRules();
        var export = new Button { Text = "CSV 저장", AutoSize = true };
        export.Click += (_, _) => SaveCsv();
        var about = new Button { Text = "사용 안내", AutoSize = true };
        about.Click += (_, _) => ShowAbout();

        bar.Controls.AddRange(new Control[]
        {
            _summary, _captureButton, _pauseButton, reset, details, openLocation, terminate,
            registerTetheringRule, manageTetheringRules, export, about
        });

        _grid.Dock = DockStyle.Fill;
        _grid.ReadOnly = true;
        _grid.AllowUserToAddRows = false;
        _grid.AllowUserToDeleteRows = false;
        _grid.AllowUserToResizeRows = false;
        _grid.RowHeadersVisible = false;
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _grid.MultiSelect = false;
        _grid.Columns.Add("Process", "프로세스");
        _grid.Columns.Add("Description", "용도 / 파일 설명");
        _grid.Columns.Add("Pid", "PID");
        _grid.Columns.Add("Sent", "보낸 양");
        _grid.Columns.Add("Received", "받은 양");
        _grid.Columns.Add("Total", "합계");
        _grid.Columns.Add("Remote", "원격 주소 (IP:포트)");
        _grid.Columns["Process"].FillWeight = 15;
        _grid.Columns["Description"].FillWeight = 25;
        _grid.Columns["Pid"].FillWeight = 7;
        _grid.Columns["Sent"].FillWeight = 12;
        _grid.Columns["Received"].FillWeight = 12;
        _grid.Columns["Total"].FillWeight = 12;
        _grid.Columns["Remote"].FillWeight = 30;
        _grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0) ShowConnectionDetails();
        };

        var footer = new Label
        {
            Dock = DockStyle.Bottom,
            Height = 27,
            Padding = new Padding(8, 4, 0, 0),
            ForeColor = Color.DimGray,
            Text = "합계는 추적 시작 후 집계한 값입니다. 연결 상세/프로세스 위치는 행을 선택한 뒤 위 버튼을 누르세요."
        };

        Controls.Add(_grid);
        Controls.Add(footer);
        Controls.Add(bar);
        _timer.Tick += (_, _) => RefreshGrid();
        _timer.Start();
        Shown += (_, _) => StartCapture();
        FormClosing += (_, _) => StopCapture(showErrors: false);
    }

    private void StartCapture()
    {
        if (_captureActive) return;
        if (TraceEventSession.IsElevated() != true)
        {
            MessageBox.Show("전체 프로세스 트래픽을 보려면 관리자 권한이 필요합니다.",
                "권한 필요", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        try
        {
            var session = new TraceEventSession("NetMonSession");
            _session = session;
            session.EnableKernelProvider(
                KernelTraceEventParser.Keywords.NetworkTCPIP |
                KernelTraceEventParser.Keywords.Process);

            var kernel = session.Source.Kernel;
            kernel.ProcessStart += e => RememberProcess(e.ProcessID, e.ImageFileName ?? e.ProcessName);
            kernel.ProcessDCStart += e => RememberProcess(e.ProcessID, e.ImageFileName ?? e.ProcessName);

            kernel.TcpIpSend += e => Record(e.ProcessID, e.size, e.daddr, e.dport, e.sport, "TCP", sent: true);
            kernel.TcpIpRecv += e => Record(e.ProcessID, e.size, e.saddr, e.sport, e.dport, "TCP", sent: false);
            kernel.TcpIpSendIPV6 += e => Record(e.ProcessID, e.size, e.daddr, e.dport, e.sport, "TCP", sent: true);
            kernel.TcpIpRecvIPV6 += e => Record(e.ProcessID, e.size, e.saddr, e.sport, e.dport, "TCP", sent: false);
            kernel.UdpIpSend += e => Record(e.ProcessID, e.size, e.daddr, e.dport, e.sport, "UDP", sent: true);
            kernel.UdpIpRecv += e => Record(e.ProcessID, e.size, e.saddr, e.sport, e.dport, "UDP", sent: false);
            kernel.UdpIpSendIPV6 += e => Record(e.ProcessID, e.size, e.daddr, e.dport, e.sport, "UDP", sent: true);
            kernel.UdpIpRecvIPV6 += e => Record(e.ProcessID, e.size, e.saddr, e.sport, e.dport, "UDP", sent: false);

            _captureActive = true;
            _captureButton.Text = "추적 중지";
            var source = session.Source;
            new Thread(() =>
            {
                try { source.Process(); }
                catch (Exception ex)
                {
                    if (_captureActive && !IsDisposed && IsHandleCreated)
                    {
                        BeginInvoke((Action)(() =>
                        {
                            StopCapture();
                            MessageBox.Show(this, "네트워크 추적이 중단되었습니다.\n" + ex.Message,
                                "추적 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        }));
                    }
                }
            }) { IsBackground = true, Name = "NetMon ETW" }.Start();
        }
        catch (Exception ex)
        {
            _captureActive = false;
            try { _session?.Dispose(); } catch { }
            _session = null;
            _captureButton.Text = "추적 시작";
            MessageBox.Show("네트워크 추적을 시작하지 못했습니다.\n" + ex.Message,
                "시작 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private string GetProcessDescription(int pid, string processName)
    {
        var shortName = Path.GetFileNameWithoutExtension(processName);
        if (KnownDescriptions.TryGetValue(shortName, out var knownDescription))
            return knownDescription;

        var cacheKey = (pid, processName);
        lock (_gate)
        {
            if (_processDescriptions.TryGetValue(cacheKey, out var cached))
                return cached;
        }

        string description;
        try
        {
            using var process = Process.GetProcessById(pid);
            var path = process.MainModule?.FileName;
            var version = string.IsNullOrWhiteSpace(path) ? null : FileVersionInfo.GetVersionInfo(path);
            description = version?.FileDescription?.Trim();
            if (string.IsNullOrWhiteSpace(description))
                description = version?.ProductName?.Trim();
            if (string.IsNullOrWhiteSpace(description))
                description = "파일 설명 정보 없음";
        }
        catch
        {
            description = "설명 조회 불가 (프로세스 종료 또는 접근 제한)";
        }

        lock (_gate) _processDescriptions[cacheKey] = description;
        return description;
    }

    private void StopCapture(bool showErrors = true)
    {
        _captureActive = false;
        var session = _session;
        _session = null;
        try { session?.Dispose(); }
        catch (Exception ex)
        {
            if (showErrors && !IsDisposed)
                MessageBox.Show(this, "ETW 추적 세션을 닫지 못했습니다.\n" + ex.Message,
                    "중지 오류", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        if (!IsDisposed && !Disposing) _captureButton.Text = "추적 시작";
    }

    private void RememberProcess(int pid, string name)
    {
        if (pid <= 0 || string.IsNullOrWhiteSpace(name)) return;
        lock (_gate) _processNames[pid] = name;
    }

    private void Record(int pid, int bytes, IPAddress remote, int remotePort, int localPort, string protocol, bool sent)
    {
        if (!_captureActive || _paused || bytes <= 0) return;

        var remoteAddress = remote == null ? "알 수 없음" : new IPEndPoint(remote, remotePort).ToString();
        var key = new ConnectionKey(pid, protocol, localPort, remoteAddress);
        lock (_gate)
        {
            if (!_traffic.TryGetValue(key, out var traffic))
            {
                traffic = new Traffic();
                _traffic.Add(key, traffic);
            }

            if (sent) traffic.Sent += bytes;
            else traffic.Received += bytes;
        }
    }

    private void RefreshGrid()
    {
        KeyValuePair<ConnectionKey, Traffic>[] snapshot;
        Dictionary<int, string> names;
        lock (_gate)
        {
            snapshot = _traffic.ToArray();
            names = new Dictionary<int, string>(_processNames);
        }

        var allProcessRows = snapshot
            .GroupBy(x => x.Key.ProcessId)
            .Select(group => new
            {
                Pid = group.Key,
                Sent = group.Sum(x => x.Value.Sent),
                Received = group.Sum(x => x.Value.Received),
                Connections = group
                    .OrderByDescending(x => x.Value.Sent + x.Value.Received)
                    .Select(x => $"{x.Key.Protocol} {x.Key.RemoteAddress}")
                    .Distinct()
                    .Take(3)
            })
            .ToArray();

        long total = allProcessRows.Sum(x => x.Sent + x.Received);
        var processRows = allProcessRows
            .OrderByDescending(x => x.Sent + x.Received)
            .Take(200)
            .ToArray();
        var elapsed = Math.Max((DateTime.UtcNow - _lastRefresh).TotalSeconds, 0.1);
        var rate = _captureActive && !_paused
            ? Format((long)((total - _lastTotal) / elapsed)) + "/초"
            : "일시정지";
        var state = !_captureActive ? "추적 중지" : _paused ? "집계 일시정지" : "추적 중";
        _summary.Text = $"{state}  |  총 {Format(total)}  |  현재 속도 {rate}";
        _lastRefresh = DateTime.UtcNow;
        _lastTotal = total;

        int? selectedPid = GetSelectedPid();
        _grid.Rows.Clear();
        DataGridViewRow selectedRow = null;
        foreach (var row in processRows)
        {
            var processName = names.TryGetValue(row.Pid, out var name) ? name : GetProcessName(row.Pid);
            var description = GetProcessDescription(row.Pid, processName);
            var index = _grid.Rows.Add(
                processName,
                description,
                row.Pid,
                Format(row.Sent),
                Format(row.Received),
                Format(row.Sent + row.Received),
                string.Join(", ", row.Connections));
            _grid.Rows[index].Tag = row.Pid;
            if (selectedPid == row.Pid) selectedRow = _grid.Rows[index];
        }

        if (selectedRow != null)
        {
            _grid.CurrentCell = selectedRow.Cells[0];
            selectedRow.Selected = true;
        }
    }

    private int? GetSelectedPid()
    {
        if (_grid.SelectedRows.Count > 0 && _grid.SelectedRows[0].Tag is int selectedPid)
            return selectedPid;

        return _grid.CurrentRow?.Tag is int currentPid ? currentPid : null;
    }

    private void ShowConnectionDetails()
    {
        var pid = GetSelectedPid();
        if (pid == null)
        {
            MessageBox.Show("먼저 프로세스를 선택하세요.", "연결 상세");
            return;
        }

        KeyValuePair<ConnectionKey, Traffic>[] details;
        string processName;
        lock (_gate)
        {
            details = _traffic
                .Where(x => x.Key.ProcessId == pid.Value)
                .OrderByDescending(x => x.Value.Sent + x.Value.Received)
                .ToArray();
            processName = _processNames.TryGetValue(pid.Value, out var name) ? name : null;
        }

        processName ??= GetProcessName(pid.Value);
        using var form = new Form
        {
            Text = $"연결 상세 - {processName} (PID {pid})",
            Width = 900,
            Height = 500,
            StartPosition = FormStartPosition.CenterParent
        };
        var grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
        };
        grid.Columns.Add("Protocol", "프로토콜");
        grid.Columns.Add("LocalPort", "로컬 포트");
        grid.Columns.Add("Remote", "원격 주소");
        grid.Columns.Add("Sent", "보낸 양");
        grid.Columns.Add("Received", "받은 양");
        grid.Columns.Add("Total", "합계");
        foreach (var item in details)
        {
            grid.Rows.Add(
                item.Key.Protocol,
                item.Key.LocalPort,
                item.Key.RemoteAddress,
                Format(item.Value.Sent),
                Format(item.Value.Received),
                Format(item.Value.Sent + item.Value.Received));
        }
        form.Controls.Add(grid);
        form.ShowDialog(this);
    }

    private void OpenProcessLocation()
    {
        var pid = GetSelectedPid();
        if (pid == null)
        {
            MessageBox.Show("먼저 프로세스를 선택하세요.", "프로세스 위치");
            return;
        }

        try
        {
            using var process = Process.GetProcessById(pid.Value);
            var path = process.MainModule?.FileName;
            if (string.IsNullOrWhiteSpace(path))
            {
                MessageBox.Show("이 프로세스의 실행 파일 위치를 확인할 수 없습니다.", "프로세스 위치");
                return;
            }

            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"")
            {
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show("프로세스 파일 위치를 열지 못했습니다.\n" + ex.Message,
                "프로세스 위치", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void StopSelectedProcess()
    {
        var pid = GetSelectedPid();
        if (pid == null)
        {
            MessageBox.Show("먼저 종료할 프로세스를 선택하세요.", "프로세스 종료");
            return;
        }

        try
        {
            using var process = Process.GetProcessById(pid.Value);
            var name = process.ProcessName;
            if (IsProtectedProcess(pid.Value, name))
            {
                MessageBox.Show(
                    $"{name} (PID {pid})은(는) Windows 핵심/서비스 프로세스이거나 이 모니터 자체라 종료할 수 없습니다.",
                    "종료 보호", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var confirm = MessageBox.Show(
                $"{name} (PID {pid})을(를) 종료할까요?\n\n" +
                "저장하지 않은 작업이 사라질 수 있습니다. 먼저 프로그램의 정상 종료를 요청합니다.",
                "프로세스 종료 확인", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            if (process.CloseMainWindow())
            {
                if (process.WaitForExit(2500))
                {
                    MessageBox.Show($"{name}을(를) 정상 종료했습니다.", "프로세스 종료");
                }
                else
                {
                    var forceConfirm = MessageBox.Show(
                        $"{name}에 정상 종료를 요청했지만 아직 실행 중입니다. 저장 확인 창이 떠 있을 수 있습니다.\n\n" +
                        "강제 종료하면 저장되지 않은 데이터가 손실될 수 있습니다. " +
                        "이 프로세스 하나만 강제 종료할까요?",
                        "강제 종료 확인", MessageBoxButtons.YesNo, MessageBoxIcon.Stop);
                    if (forceConfirm == DialogResult.Yes)
                        ForceStopProcess(process, name, pid.Value);
                }
                return;
            }

            var forceWithoutWindow = MessageBox.Show(
                $"{name}에는 정상 종료를 요청할 창이 없습니다.\n\n" +
                "강제 종료하면 저장되지 않은 데이터가 손실될 수 있습니다. " +
                "이 프로세스 하나만 강제 종료할까요?",
                "강제 종료 확인", MessageBoxButtons.YesNo, MessageBoxIcon.Stop);
            if (forceWithoutWindow != DialogResult.Yes) return;

            ForceStopProcess(process, name, pid.Value);
        }
        catch (Exception ex)
        {
            MessageBox.Show("프로세스를 종료하지 못했습니다.\n" + ex.Message,
                "종료 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void RegisterTetheringRuleForSelectedProcess()
    {
        var pid = GetSelectedPid();
        if (pid == null)
        {
            MessageBox.Show("먼저 규칙을 등록할 프로세스를 선택하세요.", "테더링 차단 등록");
            return;
        }

        try
        {
            using var process = Process.GetProcessById(pid.Value);
            var name = process.ProcessName;
            if (IsProtectedProcess(pid.Value, name))
            {
                MessageBox.Show(
                    $"{name} (PID {pid})은(는) Windows 핵심/서비스 프로세스이거나 이 모니터 자체라 규칙 대상으로 등록할 수 없습니다.",
                    "등록 보호", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var path = process.MainModule?.FileName;
            if (string.IsNullOrWhiteSpace(path))
            {
                MessageBox.Show("이 프로세스의 실행 파일 위치를 확인할 수 없습니다.", "테더링 차단 등록",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (TetheringRuleManager.IsWindowsSystemPath(path))
            {
                MessageBox.Show("Windows 폴더의 실행 파일은 자동 종료 규칙 대상으로 등록할 수 없습니다.",
                    "등록 보호", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var answer = MessageBox.Show(
                this,
                $"{name} (PID {pid})의 실행 파일에 규칙을 등록할까요?\n\n{path}\n\n" +
                $"SSID가 '{TetheringRuleManager.BlockedSsid}'이거나 Windows 데이터 통신 연결이면 " +
                "이 경로와 일치하는 실행 중 프로세스들을 강제 종료합니다. 같은 앱의 다른 인스턴스도 대상이 됩니다.\n\n" +
                "조건이 해제되면 EXE를 한 번 다시 실행하지만, 저장하지 않은 작업·열린 파일·원래 실행 인수는 복구되지 않습니다. " +
                "규칙 설치와 동시에 감시 작업을 시작합니다.",
                "테더링 차단 규칙 확인",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;

            var rule = TetheringRuleManager.Register(path, name);
            MessageBox.Show(
                $"규칙과 작업 스케줄러 등록을 완료했습니다.\n\n{rule.ProcessName}\n{rule.ExecutablePath}\n\n" +
                "현재 연결이 차단 조건에 해당하면 프로세스가 곧 종료됩니다. 조건이 해제되면 EXE가 기본 인수로 다시 실행됩니다.",
                "테더링 차단 등록",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show("테더링 차단 규칙을 등록하지 못했습니다.\n" + ex.Message,
                "등록 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ManageTetheringRules()
    {
        try
        {
            TetheringRuleManager.ShowRuleManager(this);
        }
        catch (Exception ex)
        {
            MessageBox.Show("등록된 규칙을 불러오지 못했습니다.\n" + ex.Message,
                "규칙 관리 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private static void ForceStopProcess(Process process, string name, int pid)
    {
        process.Kill(entireProcessTree: false);
        if (process.WaitForExit(2500))
            MessageBox.Show($"{name} (PID {pid})을(를) 강제 종료했습니다.", "프로세스 종료");
        else
            MessageBox.Show("종료 요청을 보냈지만 프로세스가 아직 종료되지 않았습니다.", "프로세스 종료");
    }

    private static bool IsProtectedProcess(int pid, string name)
    {
        if (pid <= 4) return true;

        return name.Equals("NetMon", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("System", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Registry", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("smss", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("csrss", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("wininit", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("winlogon", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("services", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("lsass", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("svchost", StringComparison.OrdinalIgnoreCase);
    }

    private void SaveCsv()
    {
        using var dialog = new SaveFileDialog
        {
            Filter = "CSV 파일 (*.csv)|*.csv",
            FileName = "network-traffic.csv"
        };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        KeyValuePair<ConnectionKey, Traffic>[] snapshot;
        Dictionary<int, string> names;
        lock (_gate)
        {
            snapshot = _traffic.ToArray();
            names = new Dictionary<int, string>(_processNames);
        }

        var csv = new StringBuilder();
        csv.AppendLine("process,description,pid,protocol,local_port,remote_address,sent_bytes,received_bytes,total_bytes");
        foreach (var item in snapshot.OrderByDescending(x => x.Value.Sent + x.Value.Received))
        {
            var processName = names.TryGetValue(item.Key.ProcessId, out var name)
                ? name
                : GetProcessName(item.Key.ProcessId);
            csv.Append(Csv(processName)).Append(',')
                .Append(Csv(GetProcessDescription(item.Key.ProcessId, processName))).Append(',')
                .Append(item.Key.ProcessId).Append(',')
                .Append(item.Key.Protocol).Append(',')
                .Append(item.Key.LocalPort).Append(',')
                .Append(Csv(item.Key.RemoteAddress)).Append(',')
                .Append(item.Value.Sent).Append(',')
                .Append(item.Value.Received).Append(',')
                .AppendLine((item.Value.Sent + item.Value.Received).ToString());
        }

        try
        {
            File.WriteAllText(dialog.FileName, csv.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            MessageBox.Show($"CSV 저장 완료:\n{dialog.FileName}", "CSV 저장");
        }
        catch (Exception ex)
        {
            MessageBox.Show("CSV 파일을 저장하지 못했습니다.\n" + ex.Message,
                "저장 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private static string Csv(string value) => $"\"{value.Replace("\"", "\"\"")}\"";

    private void ShowAbout()
    {
        MessageBox.Show(
            "사용 안내\n\n" +
            "Windows ETW 이벤트를 이용해 이 PC의 TCP/UDP 트래픽을 프로세스와 원격 IP·포트별로 집계합니다. " +
            "사용량이 큰 프로그램을 찾아 테더링 데이터 급증 원인을 확인하는 용도입니다.\n\n" +
            "목록의 '용도 / 파일 설명'은 실행 파일에 기록된 설명을 우선 표시하고, 흔한 프로그램은 용도를 알기 쉽게 표시합니다. " +
            "설명이 없는 앱은 파일 위치 버튼으로 실행 파일을 확인하세요. svchost는 여러 Windows 서비스가 함께 쓰므로 " +
            "이름만으로는 실제 서비스를 특정하지 못할 수 있습니다.\n\n" +
            "• 추적 중지: 수집을 멈춥니다. 다시 시작하면 새 트래픽부터 이어서 집계합니다.\n" +
            "• 일시정지: 추적은 유지하고 집계만 멈춥니다.\n" +
            "• 연결 상세: 선택한 프로세스가 통신한 주소별 사용량을 봅니다.\n" +
            "• 프로세스 종료: 먼저 정상 종료를 요청하며, 강제 종료는 별도 확인이 필요합니다.\n" +
            "• CSV 저장: 주소별 집계 내용을 파일로 저장합니다.\n\n" +
            "관리자 권한이 필요합니다. 통신 내용은 수집하지 않습니다. Windows 측 집계이므로 " +
            "통신 헤더·재전송·휴대폰의 다른 연결 등으로 휴대폰 표시량과 차이가 날 수 있습니다.",
            "사용 안내", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private static string GetProcessName(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return process.ProcessName + ".exe";
        }
        catch
        {
            return $"PID {pid}";
        }
    }

    private static string Format(long bytes)
    {
        if (bytes >= 1L << 30) return $"{bytes / (double)(1L << 30):N2} GB";
        if (bytes >= 1L << 20) return $"{bytes / (double)(1L << 20):N1} MB";
        if (bytes >= 1L << 10) return $"{bytes / (double)(1L << 10):N0} KB";
        return $"{bytes:N0} B";
    }
}
