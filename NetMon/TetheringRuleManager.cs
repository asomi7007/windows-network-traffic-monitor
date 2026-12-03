using System.Diagnostics;
using System.Drawing;
using System.Reflection;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;
using System.Windows.Forms;

namespace NetMon;

internal sealed class TetheringRule
{
    public TetheringRule(
        string taskName,
        string processName,
        string executablePath,
        string[] blockedSsids,
        string configPath,
        string scriptPath,
        string statePath)
    {
        TaskName = taskName;
        ProcessName = processName;
        ExecutablePath = executablePath;
        BlockedSsids = blockedSsids ?? Array.Empty<string>();
        ConfigPath = configPath;
        ScriptPath = scriptPath;
        StatePath = statePath;
    }

    public string TaskName { get; }
    public string ProcessName { get; }
    public string ExecutablePath { get; }
    public string[] BlockedSsids { get; }
    public string ConfigPath { get; }
    public string ScriptPath { get; }
    public string StatePath { get; }

    public TetheringRule WithBlockedSsids(string[] blockedSsids) =>
        new TetheringRule(TaskName, ProcessName, ExecutablePath, blockedSsids, ConfigPath, ScriptPath, StatePath);

    public override string ToString() =>
        $"{ProcessName} — {ExecutablePath} — SSID: {string.Join(", ", BlockedSsids)}";
}

[DataContract]
internal sealed class TetheringRuleConfiguration
{
    [DataMember(Name = "TaskName", Order = 1)]
    public string TaskName { get; set; }

    [DataMember(Name = "ExecutablePath", Order = 2)]
    public string ExecutablePath { get; set; }

    [DataMember(Name = "ProcessName", Order = 3)]
    public string ProcessName { get; set; }

    [DataMember(Name = "BlockedSsids", Order = 4, EmitDefaultValue = false)]
    public string[] BlockedSsids { get; set; }

    [DataMember(Name = "BlockedSsid", Order = 5, EmitDefaultValue = false)]
    public string BlockedSsid { get; set; }
}

internal sealed class TetheringRuleAlreadyRegisteredException : InvalidOperationException
{
    public TetheringRuleAlreadyRegisteredException(TetheringRule rule)
        : base("이 실행 파일에는 이미 테더링 차단 규칙이 등록되어 있습니다.")
    {
        Rule = rule;
    }

    public TetheringRule Rule { get; }
}

internal static class TetheringRuleManager
{
    private const string TaskNamePrefix = "NetMon-Tethering-";
    private static readonly string RuleDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "NetMon",
        "Rules");

    public static bool IsWindowsSystemPath(string path)
    {
        var windowsDirectory = Path.GetFullPath(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows))
            .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var fullPath = Path.GetFullPath(path);
        return fullPath.StartsWith(windowsDirectory, StringComparison.OrdinalIgnoreCase);
    }

    public static TetheringRule Register(string executablePath, string processName, string blockedSsid)
    {
        var fullPath = Path.GetFullPath(executablePath);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException("선택한 프로세스의 실행 파일을 찾을 수 없습니다.", fullPath);
        if (IsWindowsSystemPath(fullPath))
            throw new InvalidOperationException("Windows 폴더의 실행 파일은 자동 종료 규칙 대상으로 등록할 수 없습니다.");

        var existingRule = FindByExecutablePath(fullPath);
        if (existingRule != null)
            throw new TetheringRuleAlreadyRegisteredException(existingRule);

        string hash;
        using (var algorithm = SHA256.Create())
        {
            hash = BitConverter.ToString(algorithm.ComputeHash(Encoding.UTF8.GetBytes(fullPath)))
                .Replace("-", string.Empty)
                .Substring(0, 16)
                .ToLowerInvariant();
        }
        var taskName = TaskNamePrefix + hash;
        var configPath = Path.Combine(RuleDirectory, hash + ".json");
        var scriptPath = Path.Combine(RuleDirectory, hash + ".ps1");
        var statePath = Path.Combine(RuleDirectory, hash + ".state");
        if (File.Exists(configPath))
            throw new TetheringRuleAlreadyRegisteredException(ReadRule(configPath, ReadConfiguration(configPath)));
        if (File.Exists(scriptPath))
            throw new InvalidOperationException("기존 규칙 스크립트 파일이 남아 있습니다. '규칙 관리'에서 규칙을 확인하거나 정리하세요.");

        Directory.CreateDirectory(RuleDirectory);
        var blockedSsids = string.IsNullOrWhiteSpace(blockedSsid)
            ? Array.Empty<string>()
            : new[] { blockedSsid };
        var rule = new TetheringRule(taskName, processName, fullPath, blockedSsids, configPath, scriptPath, statePath);
        var configuration = SerializeRule(rule);

        File.WriteAllText(configPath, configuration, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.WriteAllText(scriptPath, ReadWatcherScript(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

        var taskXmlPath = Path.Combine(Path.GetTempPath(), $"NetMon-{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(taskXmlPath, BuildTaskXml(rule), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            RunSchtasks("/Create", "/TN", rule.TaskName, "/XML", taskXmlPath);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"규칙 파일은 만들었지만 작업 스케줄러 등록에 실패했습니다. 파일을 확인하거나 '규칙 관리'에서 정리하세요.\n{scriptPath}\n{ex.Message}",
                ex);
        }
        finally
        {
            if (File.Exists(taskXmlPath))
                File.Delete(taskXmlPath);
        }

        Exception enforcementError = null;
        try
        {
            RunPowerShell(rule, enforceOnce: true);
        }
        catch (Exception ex)
        {
            enforcementError = ex;
        }

        try
        {
            RunSchtasks("/Run", "/TN", rule.TaskName);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"규칙은 등록했지만 감시 작업 시작에 실패했습니다. 로그를 확인하거나 네트워크 변경 후 다시 시도하세요.\n{ex.Message}",
                ex);
        }

        if (enforcementError != null)
        {
            throw new InvalidOperationException(
                $"감시 작업은 등록했지만 즉시 차단 적용에 실패했습니다. 작업이 다시 확인하도록 실행했으며 규칙 로그를 확인하세요.\n{enforcementError.Message}",
                enforcementError);
        }

        return rule;
    }

    public static TetheringRule AddCurrentSsid(TetheringRule rule)
    {
        var currentSsid = GetCurrentSsid();
        if (string.IsNullOrWhiteSpace(currentSsid))
            throw new InvalidOperationException("현재 연결된 Wi-Fi SSID를 확인할 수 없습니다. Wi-Fi 테더링에 연결한 뒤 다시 시도하세요.");

        if (rule.BlockedSsids.Contains(currentSsid, StringComparer.OrdinalIgnoreCase))
            return rule;

        StopScheduledTaskIfRunning(rule.TaskName, disable: false);
        var updatedRule = rule.WithBlockedSsids(rule.BlockedSsids.Append(currentSsid).ToArray());
        File.WriteAllText(rule.ConfigPath, SerializeRule(updatedRule),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        Exception enforcementError = null;
        try
        {
            RunPowerShell(updatedRule, enforceOnce: true);
        }
        catch (Exception ex)
        {
            enforcementError = ex;
        }

        RunSchtasks("/Run", "/TN", rule.TaskName);
        if (enforcementError != null)
        {
            throw new InvalidOperationException(
                $"SSID는 규칙에 추가했지만 즉시 차단 적용에 실패했습니다. 감시 작업이 다시 확인하며 규칙 로그를 확인하세요.\n{enforcementError.Message}",
                enforcementError);
        }

        return updatedRule;
    }

    public static string GetCurrentSsid()
    {
        var netshPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "netsh.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = netshPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        AddArgument(startInfo, "wlan");
        AddArgument(startInfo, "show");
        AddArgument(startInfo, "interfaces");

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("현재 Wi-Fi 연결 정보를 조회하지 못했습니다.");
        var standardOutput = process.StandardOutput.ReadToEndAsync();
        var standardError = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        var output = Task.WhenAll(standardOutput, standardError).GetAwaiter().GetResult();
        if (process.ExitCode != 0)
            return null;

        foreach (var line in output[0].Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = line.IndexOf(':');
            if (separator <= 0 ||
                !line.Substring(0, separator).Trim().Equals("SSID", StringComparison.OrdinalIgnoreCase))
                continue;

            var ssid = line.Substring(separator + 1).Trim();
            if (!string.IsNullOrWhiteSpace(ssid))
                return ssid;
        }

        return null;
    }

    public static TetheringRule FindByExecutablePath(string executablePath)
    {
        var fullPath = Path.GetFullPath(executablePath);
        return ReadRules().FirstOrDefault(rule =>
            string.Equals(rule.ExecutablePath, fullPath, StringComparison.OrdinalIgnoreCase));
    }

    public static TetheringRule[] FindByProcessName(string processName)
    {
        return ReadRules()
            .Where(rule => string.Equals(rule.ProcessName, processName, StringComparison.OrdinalIgnoreCase))
            .ToArray();
    }

    public static void ShowRuleManager(IWin32Window owner)
    {
        var rules = ReadRules();
        using var dialog = new Form
        {
            Text = "테더링 차단 규칙 관리",
            Width = 780,
            Height = 380,
            MinimumSize = new Size(600, 280),
            StartPosition = FormStartPosition.CenterParent
        };
        var list = new ListBox { Dock = DockStyle.Fill, HorizontalScrollbar = true };
        foreach (var rule in rules)
            list.Items.Add(rule);

        var addSsid = new Button { Text = "현재 테더링 SSID 추가", AutoSize = true, Enabled = false };
        var remove = new Button { Text = "선택 규칙 제거", AutoSize = true, Enabled = false };
        var close = new Button { Text = "닫기", AutoSize = true, DialogResult = DialogResult.Cancel };
        list.SelectedIndexChanged += (_, _) =>
        {
            var hasSelection = list.SelectedItem is TetheringRule;
            remove.Enabled = hasSelection;
            addSsid.Enabled = hasSelection;
        };
        addSsid.Click += (_, _) =>
        {
            if (list.SelectedItem is not TetheringRule selected) return;
            try
            {
                var updated = AddCurrentSsid(selected);
                if (updated.BlockedSsids.Length == selected.BlockedSsids.Length)
                {
                    MessageBox.Show(dialog, "현재 연결된 SSID는 이미 이 규칙에 포함되어 있습니다.",
                        "SSID 추가", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                var index = list.SelectedIndex;
                list.Items.RemoveAt(index);
                list.Items.Insert(index, updated);
                list.SelectedIndex = index;
            }
            catch (Exception ex)
            {
                MessageBox.Show(dialog, "현재 연결된 SSID를 규칙에 추가하지 못했습니다.\n" + ex.Message,
                    "SSID 추가 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        };
        remove.Click += (_, _) =>
        {
            if (list.SelectedItem is not TetheringRule selected) return;
            var answer = MessageBox.Show(
                dialog,
                $"다음 차단 규칙을 제거할까요?\n\n{selected.ProcessName}\n{selected.ExecutablePath}\n\n" +
                "방화벽 규칙을 제거하고 정책으로 정지한 서비스 또는 프로세스를 복구합니다.",
                "규칙 제거 확인",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;

            try
            {
                Remove(selected);
                list.Items.Remove(selected);
            }
            catch (Exception ex)
            {
                MessageBox.Show(dialog, "규칙을 제거하지 못했습니다.\n" + ex.Message,
                    "규칙 제거 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        };

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(8)
        };
        buttons.Controls.Add(close);
        buttons.Controls.Add(remove);
        buttons.Controls.Add(addSsid);
        dialog.Controls.Add(list);
        dialog.Controls.Add(buttons);
        dialog.CancelButton = close;

        if (rules.Length == 0)
            MessageBox.Show(owner, "등록된 테더링 차단 규칙이 없습니다.", "규칙 관리",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        else
            dialog.ShowDialog(owner);
    }

    private static TetheringRule[] ReadRules()
    {
        if (!Directory.Exists(RuleDirectory))
            return Array.Empty<TetheringRule>();

        var watcherScript = ReadWatcherScript();
        return Directory.GetFiles(RuleDirectory, "*.json")
            .Select(path => ReadAndUpgradeRule(path, watcherScript))
            .OrderBy(x => x.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static TetheringRule ReadAndUpgradeRule(string configPath, string watcherScript)
    {
        var configuration = ReadConfiguration(configPath);
        var rule = ReadRule(configPath, configuration);
        var needsConfigUpgrade = configuration.BlockedSsids == null;
        var needsScriptUpgrade = !File.Exists(rule.ScriptPath) ||
            !string.Equals(File.ReadAllText(rule.ScriptPath, Encoding.UTF8), watcherScript, StringComparison.Ordinal);
        if (!needsConfigUpgrade && !needsScriptUpgrade)
            return rule;

        if (needsConfigUpgrade)
        {
            File.WriteAllText(rule.ConfigPath, SerializeRule(rule),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        if (needsScriptUpgrade)
        {
            File.WriteAllText(rule.ScriptPath, watcherScript,
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        }

        StopScheduledTaskIfRunning(rule.TaskName, disable: false);
        RunPowerShell(rule, enforceOnce: true);
        RunSchtasks("/Run", "/TN", rule.TaskName);
        return rule;
    }

    private static TetheringRuleConfiguration ReadConfiguration(string configPath)
    {
        var serializer = new DataContractJsonSerializer(typeof(TetheringRuleConfiguration));
        using (var stream = File.OpenRead(configPath))
        {
            return (TetheringRuleConfiguration)serializer.ReadObject(stream);
        }
    }

    private static TetheringRule ReadRule(string configPath, TetheringRuleConfiguration configuration)
    {
        var taskName = configuration.TaskName;
        var processName = configuration.ProcessName;
        var executablePath = configuration.ExecutablePath;
        string[] blockedSsids;
        if (configuration.BlockedSsids != null)
        {
            blockedSsids = configuration.BlockedSsids
                .Where(x => !string.IsNullOrWhiteSpace(x))
                .ToArray();
        }
        else
        {
            var currentSsid = GetCurrentSsid();
            blockedSsids = string.IsNullOrWhiteSpace(currentSsid)
                ? Array.Empty<string>()
                : new[] { currentSsid };
        }
        var stem = Path.GetFileNameWithoutExtension(configPath);
        if (string.IsNullOrWhiteSpace(taskName) ||
            !taskName.Equals(TaskNamePrefix + stem, StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(processName) ||
            string.IsNullOrWhiteSpace(executablePath))
        {
            throw new InvalidDataException($"규칙 설정 파일의 내용이 올바르지 않습니다: {configPath}");
        }

        return new TetheringRule(
            taskName,
            processName,
            executablePath,
            blockedSsids,
            configPath,
            Path.Combine(RuleDirectory, stem + ".ps1"),
            Path.Combine(RuleDirectory, stem + ".state"));
    }

    private static void Remove(TetheringRule rule)
    {
        if (!rule.TaskName.StartsWith(TaskNamePrefix, StringComparison.Ordinal))
            throw new InvalidOperationException("NetMon 규칙으로 확인되지 않은 작업입니다.");

        StopScheduledTaskIfRunning(rule.TaskName, disable: true);
        RunPowerShell(rule, enforceOnce: false, removeRule: true);
        RunSchtasks("/Delete", "/TN", rule.TaskName, "/F");
        if (File.Exists(rule.ConfigPath)) File.Delete(rule.ConfigPath);
        if (File.Exists(rule.StatePath)) File.Delete(rule.StatePath);
        var serviceStatePath = Path.ChangeExtension(rule.ConfigPath, ".services");
        if (File.Exists(serviceStatePath)) File.Delete(serviceStatePath);
        if (File.Exists(rule.ScriptPath)) File.Delete(rule.ScriptPath);
    }

    private static string ReadWatcherScript()
    {
        const string resourceName = "NetMon.Scripts.TetheringGuard.ps1";
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"내장된 규칙 스크립트를 찾을 수 없습니다: {resourceName}");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static string SerializeRule(TetheringRule rule)
    {
        var configuration = new TetheringRuleConfiguration
        {
            TaskName = rule.TaskName,
            ExecutablePath = rule.ExecutablePath,
            ProcessName = rule.ProcessName,
            BlockedSsids = rule.BlockedSsids
        };
        var serializer = new DataContractJsonSerializer(typeof(TetheringRuleConfiguration));
        using (var stream = new MemoryStream())
        {
            serializer.WriteObject(stream, configuration);
            return Encoding.UTF8.GetString(stream.ToArray());
        }
    }

    private static string BuildTaskXml(TetheringRule rule)
    {
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        var currentSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("현재 Windows 사용자 SID를 확인할 수 없습니다.");
        var windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var powershellPath = Path.Combine(windowsDirectory, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        var eventQuery =
            "<QueryList><Query Id=\"0\" Path=\"Microsoft-Windows-NetworkProfile/Operational\">" +
            "<Select Path=\"Microsoft-Windows-NetworkProfile/Operational\">" +
            "*[System[Provider[@Name='Microsoft-Windows-NetworkProfile'] and " +
            "(EventID=10000 or EventID=10001 or EventID=4004)]]" +
            "</Select></Query></QueryList>";
        var arguments =
            $"-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass " +
            $"-File \"{rule.ScriptPath}\" -ConfigPath \"{rule.ConfigPath}\"";

        var document = new XDocument(
            new XDeclaration("1.0", "utf-8", null),
            new XElement(ns + "Task",
                new XAttribute("version", "1.4"),
                new XElement(ns + "RegistrationInfo",
                    new XElement(ns + "Author", "NetMon"),
                    new XElement(ns + "Description",
                        $"Blocks {rule.ProcessName} with Windows Firewall and stops its process and associated services on the configured tethered or metered network.")),
                new XElement(ns + "Triggers",
                    new XElement(ns + "LogonTrigger",
                        new XElement(ns + "Enabled", "true")),
                    new XElement(ns + "EventTrigger",
                        new XElement(ns + "Enabled", "true"),
                        new XElement(ns + "Subscription", eventQuery))),
                new XElement(ns + "Principals",
                    new XElement(ns + "Principal",
                        new XAttribute("id", "Author"),
                        new XElement(ns + "UserId", currentSid),
                        new XElement(ns + "LogonType", "InteractiveToken"),
                        new XElement(ns + "RunLevel", "HighestAvailable"))),
                new XElement(ns + "Settings",
                    new XElement(ns + "MultipleInstancesPolicy", "IgnoreNew"),
                    new XElement(ns + "DisallowStartIfOnBatteries", "false"),
                    new XElement(ns + "StopIfGoingOnBatteries", "false"),
                    new XElement(ns + "AllowHardTerminate", "true"),
                    new XElement(ns + "StartWhenAvailable", "true"),
                    new XElement(ns + "RunOnlyIfNetworkAvailable", "false"),
                    new XElement(ns + "AllowStartOnDemand", "true"),
                    new XElement(ns + "Enabled", "true"),
                    new XElement(ns + "Hidden", "true"),
                    new XElement(ns + "ExecutionTimeLimit", "PT0S"),
                    new XElement(ns + "Priority", "7")),
                new XElement(ns + "Actions",
                    new XAttribute("Context", "Author"),
                    new XElement(ns + "Exec",
                        new XElement(ns + "Command", powershellPath),
                        new XElement(ns + "Arguments", arguments),
                        new XElement(ns + "WorkingDirectory", Path.GetDirectoryName(rule.ScriptPath))))));

        return document.ToString(SaveOptions.DisableFormatting);
    }

    private static void RunPowerShell(
        TetheringRule rule,
        bool enforceOnce,
        bool removeRule = false)
    {
        var powershellPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32",
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = powershellPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        AddArgument(startInfo, "-NoProfile");
        AddArgument(startInfo, "-NonInteractive");
        AddArgument(startInfo, "-WindowStyle");
        AddArgument(startInfo, "Hidden");
        AddArgument(startInfo, "-ExecutionPolicy");
        AddArgument(startInfo, "Bypass");
        AddArgument(startInfo, "-File");
        AddArgument(startInfo, rule.ScriptPath);
        AddArgument(startInfo, "-ConfigPath");
        AddArgument(startInfo, rule.ConfigPath);
        if (enforceOnce)
            AddArgument(startInfo, "-EnforceOnce");
        if (removeRule)
            AddArgument(startInfo, "-RemoveRule");

        RunProcess(startInfo, "차단 감시 스크립트");
    }

    private static void StopScheduledTaskIfRunning(string taskName, bool disable)
    {
        var command =
            "$ErrorActionPreference = 'Stop'; " +
            $"$task = Get-ScheduledTask -TaskName '{taskName}' -ErrorAction SilentlyContinue; " +
            "if ($null -ne $task) { " +
            "if ($task.State -eq 'Running') { Stop-ScheduledTask -InputObject $task -ErrorAction Stop }; " +
            (disable ? "Disable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null; " : string.Empty) +
            "}";
        var startInfo = new ProcessStartInfo
        {
            FileName = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "System32",
                "WindowsPowerShell",
                "v1.0",
                "powershell.exe"),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        AddArgument(startInfo, "-NoProfile");
        AddArgument(startInfo, "-NonInteractive");
        AddArgument(startInfo, "-ExecutionPolicy");
        AddArgument(startInfo, "Bypass");
        AddArgument(startInfo, "-Command");
        AddArgument(startInfo, command);
        RunProcess(startInfo, "작업 스케줄러 정리");
    }

    private static void RunProcess(ProcessStartInfo startInfo, string operation)
    {
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"{operation}을(를) 시작하지 못했습니다.");
        var standardOutput = process.StandardOutput.ReadToEndAsync();
        var standardError = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        var output = Task.WhenAll(standardOutput, standardError).GetAwaiter().GetResult();
        if (process.ExitCode != 0)
        {
            var details = string.Join(Environment.NewLine, output.Where(x => !string.IsNullOrWhiteSpace(x)));
            throw new InvalidOperationException(
                $"{operation}이(가) 실패했습니다 (코드 {process.ExitCode}).\n{details}");
        }
    }

    private static void AddArgument(ProcessStartInfo startInfo, string argument)
    {
        if (startInfo.Arguments.Length > 0)
            startInfo.Arguments += " ";

        var quoted = new StringBuilder("\"");
        var backslashes = 0;
        foreach (var character in argument)
        {
            if (character == '\\')
            {
                backslashes++;
            }
            else if (character == '"')
            {
                quoted.Append('\\', backslashes * 2 + 1);
                quoted.Append('"');
                backslashes = 0;
            }
            else
            {
                quoted.Append('\\', backslashes);
                quoted.Append(character);
                backslashes = 0;
            }
        }

        quoted.Append('\\', backslashes * 2);
        quoted.Append('"');
        startInfo.Arguments += quoted.ToString();
    }

    private static void RunSchtasks(params string[] arguments)
    {
        var schtasksPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "schtasks.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = schtasksPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var argument in arguments)
            AddArgument(startInfo, argument);

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("작업 스케줄러 명령을 시작하지 못했습니다.");
        var standardOutput = process.StandardOutput.ReadToEndAsync();
        var standardError = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        var output = Task.WhenAll(standardOutput, standardError).GetAwaiter().GetResult();
        if (process.ExitCode != 0)
        {
            var details = string.Join(Environment.NewLine, output.Where(x => !string.IsNullOrWhiteSpace(x)));
            throw new InvalidOperationException(
                $"작업 스케줄러 명령이 실패했습니다 (코드 {process.ExitCode}).\n{details}");
        }
    }
}
