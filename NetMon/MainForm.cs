using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace NetMon;

internal readonly struct ConnectionKey : IEquatable<ConnectionKey>
{
    public ConnectionKey(int processId, string protocol, int localPort, string remoteAddress)
    {
        ProcessId = processId;
        Protocol = protocol;
        LocalPort = localPort;
        RemoteAddress = remoteAddress;
    }

    public int ProcessId { get; }
    public string Protocol { get; }
    public int LocalPort { get; }
    public string RemoteAddress { get; }

    public bool Equals(ConnectionKey other) =>
        ProcessId == other.ProcessId &&
        LocalPort == other.LocalPort &&
        string.Equals(Protocol, other.Protocol, StringComparison.Ordinal) &&
        string.Equals(RemoteAddress, other.RemoteAddress, StringComparison.Ordinal);

    public override bool Equals(object obj) => obj is ConnectionKey other && Equals(other);

    public override int GetHashCode()
    {
        unchecked
        {
            var hash = ProcessId;
            hash = (hash * 397) ^ LocalPort;
            hash = (hash * 397) ^ StringComparer.Ordinal.GetHashCode(Protocol ?? string.Empty);
            hash = (hash * 397) ^ StringComparer.Ordinal.GetHashCode(RemoteAddress ?? string.Empty);
            return hash;
        }
    }
}

internal sealed class ProcessTrafficSnapshot
{
    public ProcessTrafficSnapshot(int pid, long sent, long received, string[] connections)
    {
        Pid = pid;
        Sent = sent;
        Received = received;
        Connections = connections;
    }

    public int Pid { get; }
    public long Sent { get; }
    public long Received { get; }
    public string[] Connections { get; }
}

internal sealed class Traffic
{
    public long Sent;
    public long Received;
}

public sealed class MainForm : Form
{
    private const double HighTrafficThresholdBytesPerSecond = 3 * 1024 * 1024;
    private const double HighTrafficDurationSeconds = 3;
    private readonly object _gate = new();
    private readonly Dictionary<ConnectionKey, Traffic> _traffic = new();
    private readonly Dictionary<int, string> _processNames = new();
    private readonly Dictionary<int, string> _processPaths = new();
    private readonly Dictionary<(int Pid, string ProcessName), string> _processDescriptions = new();
    private readonly Dictionary<int, (long Sent, long Received)> _lastProcessTotals = new();
    private readonly Dictionary<int, double> _highTrafficDurations = new();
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
    private readonly NotifyIcon _trayIcon = new();
    private TraceEventSession _session;
    private long _lastTotal;
    private DateTime _lastRefresh = DateTime.UtcNow;
    private DateTime _lastProcessSampleTime;
    private double _trayUploadRate;
    private double _trayDownloadRate;
    private string _highTrafficProcessName;
    private double _highTrafficProcessRate;
    private volatile bool _captureActive;
    private volatile bool _paused;
    private bool _exitRequested;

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
        InitializeTrayIcon();
        _timer.Tick += (_, _) => RefreshGrid();
        _timer.Start();
        Shown += (_, _) => StartCapture();
        Resize += (_, _) =>
        {
            if (WindowState == FormWindowState.Minimized)
                HideToTray();
        };
        FormClosing += (_, e) =>
        {
            if (!_exitRequested && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                HideToTray();
                return;
            }

            StopCapture(showErrors: false);
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
        };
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
        lock (_gate)
        {
            _processNames[pid] = name;
            _processPaths.Remove(pid);
        }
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
            .Select(group => new ProcessTrafficSnapshot(
                group.Key,
                group.Sum(x => x.Value.Sent),
                group.Sum(x => x.Value.Received),
                group
                    .OrderByDescending(x => x.Value.Sent + x.Value.Received)
                    .Select(x => $"{x.Key.Protocol} {x.Key.RemoteAddress}")
                    .Distinct()
                    .Take(3)
                    .ToArray()))
            .ToArray();

        UpdateTrayRates(allProcessRows, names);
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
            var executablePath = GetProcessExecutablePath(row.Pid);
            if (!string.IsNullOrWhiteSpace(executablePath))
            {
                lock (_gate) _processPaths[row.Pid] = executablePath;
            }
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

    private void InitializeTrayIcon()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("창 열기", null, (_, _) => RestoreFromTray());
        menu.Items.Add("종료", null, (_, _) =>
        {
            _exitRequested = true;
            Close();
        });

        _trayIcon.Text = "NetMon: 네트워크 사용량 모니터";
        _trayIcon.ContextMenuStrip = menu;
        _trayIcon.Icon = CreateTrayIcon("0k", "0k", highTraffic: false);
        _trayIcon.Visible = true;
        _trayIcon.MouseDoubleClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left)
                RestoreFromTray();
        };
    }

    private void UpdateTrayRates(
        IEnumerable<ProcessTrafficSnapshot> processRows,
        IReadOnlyDictionary<int, string> names)
    {
        var now = DateTime.UtcNow;
        var elapsed = _lastProcessSampleTime == default
            ? 0
            : Math.Max((now - _lastProcessSampleTime).TotalSeconds, 0.001);
        var currentTotals = new Dictionary<int, (long Sent, long Received)>();
        double totalSentRate = 0;
        double totalReceivedRate = 0;
        var highRate = 0d;
        var highProcessName = (string)null;

        foreach (var row in processRows)
        {
            currentTotals[row.Pid] = (row.Sent, row.Received);

            if (elapsed <= 0 || !_captureActive || _paused ||
                !_lastProcessTotals.TryGetValue(row.Pid, out var previous))
            {
                _highTrafficDurations.Remove(row.Pid);
                continue;
            }

            var sentRate = Math.Max(0, row.Sent - previous.Sent) / elapsed;
            var receivedRate = Math.Max(0, row.Received - previous.Received) / elapsed;
            totalSentRate += sentRate;
            totalReceivedRate += receivedRate;
            var combinedRate = sentRate + receivedRate;

            if (combinedRate >= HighTrafficThresholdBytesPerSecond && elapsed <= 2)
            {
                _highTrafficDurations.TryGetValue(row.Pid, out var duration);
                duration += elapsed;
                _highTrafficDurations[row.Pid] = duration;
                if (duration >= HighTrafficDurationSeconds && combinedRate > highRate)
                {
                    highRate = combinedRate;
                    highProcessName = names.TryGetValue(row.Pid, out var name) ? name : GetProcessName(row.Pid);
                }
            }
            else
            {
                _highTrafficDurations.Remove(row.Pid);
            }
        }

        foreach (var pid in _lastProcessTotals.Keys.Where(pid => !currentTotals.ContainsKey(pid)).ToArray())
            _highTrafficDurations.Remove(pid);

        _lastProcessTotals.Clear();
        foreach (var pair in currentTotals)
            _lastProcessTotals[pair.Key] = pair.Value;
        _lastProcessSampleTime = now;
        _trayUploadRate = totalSentRate;
        _trayDownloadRate = totalReceivedRate;
        _highTrafficProcessName = highProcessName;
        _highTrafficProcessRate = highRate;
        UpdateTrayIcon();
    }

    private void UpdateTrayIcon()
    {
        var highTraffic = !string.IsNullOrWhiteSpace(_highTrafficProcessName);
        var nextIcon = CreateTrayIcon(
            FormatTrayIconRate(_trayUploadRate),
            FormatTrayIconRate(_trayDownloadRate),
            highTraffic);
        var previousIcon = _trayIcon.Icon;
        _trayIcon.Icon = nextIcon;
        previousIcon?.Dispose();

        var tooltip = $"U {_trayUploadRate / (1024 * 1024):0.0} D {_trayDownloadRate / (1024 * 1024):0.0} MB/s";
        if (highTraffic)
            tooltip += $" | HIGH {_highTrafficProcessName} {_highTrafficProcessRate / (1024 * 1024):0.0} MB/s";
        _trayIcon.Text = tooltip.Length <= 63 ? tooltip : tooltip.Substring(0, 63);
    }

    private void HideToTray()
    {
        Hide();
        ShowInTaskbar = false;
    }

    private void RestoreFromTray()
    {
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private static string FormatTrayIconRate(double bytesPerSecond)
    {
        if (bytesPerSecond >= 100 * 1024 * 1024) return "99+M";
        if (bytesPerSecond >= 10 * 1024 * 1024) return $"{bytesPerSecond / (1024 * 1024):0}M";
        if (bytesPerSecond >= 1024 * 1024) return $"{bytesPerSecond / (1024 * 1024):0.0}M";
        return $"{bytesPerSecond / 1024:0}k";
    }

    private static Icon CreateTrayIcon(string uploadRate, string downloadRate, bool highTraffic)
    {
        using var bitmap = new Bitmap(32, 32);
        using (var graphics = Graphics.FromImage(bitmap))
        using (var font = new Font("Segoe UI", 8, FontStyle.Bold, GraphicsUnit.Pixel))
        using (var background = new SolidBrush(highTraffic ? Color.Firebrick : Color.FromArgb(38, 48, 62)))
        using (var foreground = new SolidBrush(Color.White))
        {
            graphics.Clear(Color.Transparent);
            graphics.FillRectangle(background, 0, 0, bitmap.Width, bitmap.Height);
            graphics.DrawString("U" + uploadRate, font, foreground, 1, 3);
            graphics.DrawString("D" + downloadRate, font, foreground, 1, 17);
        }

        var handle = bitmap.GetHicon();
        try
        {
            using var icon = Icon.FromHandle(handle);
            return (Icon)icon.Clone();
        }
        finally
        {
            DestroyIcon(handle);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr iconHandle);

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

        string rememberedName;
        string rememberedPath;
        lock (_gate)
        {
            rememberedName = _processNames.TryGetValue(pid.Value, out var name) ? name : null;
            _processPaths.TryGetValue(pid.Value, out rememberedPath);
        }

        try
        {
            if (!string.IsNullOrWhiteSpace(rememberedPath))
            {
                var existing = TetheringRuleManager.FindByExecutablePath(rememberedPath);
                if (existing != null)
                {
                    ShowExistingTetheringRule(existing);
                    return;
                }
            }

            var currentSsid = TetheringRuleManager.GetCurrentSsid();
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
            var existingRule = TetheringRuleManager.FindByExecutablePath(path);
            if (existingRule != null)
            {
                ShowExistingTetheringRule(existingRule);
                return;
            }

            var networkDescription = string.IsNullOrWhiteSpace(currentSsid)
                ? "현재 연결된 Wi-Fi SSID를 확인하지 못했습니다. 이 규칙은 Windows 데이터 통신 연결을 대상으로 합니다."
                : $"현재 연결된 Wi-Fi SSID '{currentSsid}'를 규칙에 저장합니다. Windows 데이터 통신 연결도 대상으로 합니다.";
            var answer = MessageBox.Show(
                this,
                $"{name} (PID {pid})의 실행 파일에 규칙을 등록할까요?\n\n{path}\n\n" +
                $"{networkDescription}\n\n" +
                "등록한 SSID 또는 Windows 데이터 통신 연결이면 " +
                "이 경로와 일치하는 실행 중 프로세스와 해당 프로세스에서 실행 중인 서비스를 정지하고, " +
                "Windows 방화벽에서도 네트워크 통신을 차단합니다. 같은 앱의 다른 인스턴스도 대상이 됩니다.\n\n" +
                "조건이 해제되면 정지된 서비스 또는 EXE를 다시 실행하지만, 저장하지 않은 작업·열린 파일·원래 실행 인수는 복구되지 않습니다. " +
                "규칙 설치와 동시에 감시 작업을 시작합니다.",
                "테더링 차단 규칙 확인",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;

            var rule = TetheringRuleManager.Register(path, name, currentSsid);
            MessageBox.Show(
                $"규칙과 작업 스케줄러 등록을 완료했습니다.\n\n{rule.ProcessName}\n{rule.ExecutablePath}\n\n" +
                $"저장된 테더링 SSID: {(rule.BlockedSsids.Length == 0 ? "없음" : string.Join(", ", rule.BlockedSsids))}\n\n" +
                "현재 연결이 차단 조건이면 프로세스·연결된 서비스를 정지하고 방화벽 차단을 적용했습니다. " +
                "조건이 해제되면 정지한 서비스 또는 EXE를 다시 실행합니다.",
                "테더링 차단 등록",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (TetheringRuleAlreadyRegisteredException ex)
        {
            ShowExistingTetheringRule(ex.Rule);
        }
        catch (ArgumentException ex) when (
            ex.ParamName == "processId" && !string.IsNullOrWhiteSpace(rememberedName))
        {
            var processName = Path.GetFileNameWithoutExtension(rememberedName);
            var matchingRules = TetheringRuleManager.FindByProcessName(processName);
            if (matchingRules.Length > 0)
            {
                ShowExistingTetheringRule(matchingRules[0]);
                return;
            }

            MessageBox.Show(
                "선택한 프로세스가 이미 종료되어 실행 파일 경로를 확인할 수 없습니다. 목록을 새로 고친 뒤 다시 선택하세요.",
                "테더링 차단 등록", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show("테더링 차단 규칙을 등록하지 못했습니다.\n" + ex.Message,
                "등록 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ShowExistingTetheringRule(TetheringRule rule)
    {
        MessageBox.Show(
            $"이미 차단 규칙에 등록되어 있습니다.\n\n{rule.ProcessName}\n{rule.ExecutablePath}\n\n" +
            "등록된 규칙은 '차단 규칙 관리'에서 확인할 수 있습니다.",
            "이미 등록된 규칙", MessageBoxButtons.OK, MessageBoxIcon.Information);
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
        process.Kill();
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
            "• 트레이 아이콘: 업로드/다운로드 속도를 표시합니다. 한 프로세스가 초당 3 MiB 이상을 3초 연속 전송하면 빨간색으로 바뀝니다. " +
            "창 닫기/최소화는 트레이로 숨기며, 아이콘 더블클릭으로 창을 복원합니다.\n" +
            "• 테더링 차단 규칙: 현재 연결된 Wi-Fi 이름을 자동 저장하고, 다른 테더링 장비 이름은 규칙 관리에서 추가할 수 있습니다.\n\n" +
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

    private static string GetProcessExecutablePath(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return process.MainModule?.FileName;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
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
