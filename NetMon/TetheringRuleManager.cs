using System.Diagnostics;
using System.Drawing;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using System.Windows.Forms;

namespace NetMon;

internal sealed record TetheringRule(
    string TaskName,
    string ProcessName,
    string ExecutablePath,
    string BlockedSsid,
    string ConfigPath,
    string ScriptPath,
    string StatePath)
{
    public override string ToString() => $"{ProcessName} — {ExecutablePath}";
}

internal static class TetheringRuleManager
{
    private const string TaskNamePrefix = "NetMon-Tethering-";
    public const string BlockedSsid = "신자의 S26 Ultra";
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

    public static TetheringRule Register(string executablePath, string processName)
    {
        var fullPath = Path.GetFullPath(executablePath);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException("선택한 프로세스의 실행 파일을 찾을 수 없습니다.", fullPath);
        if (IsWindowsSystemPath(fullPath))
            throw new InvalidOperationException("Windows 폴더의 실행 파일은 자동 종료 규칙 대상으로 등록할 수 없습니다.");

        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(fullPath)))
            .Substring(0, 16)
            .ToLowerInvariant();
        var taskName = TaskNamePrefix + hash;
        var configPath = Path.Combine(RuleDirectory, hash + ".json");
        var scriptPath = Path.Combine(RuleDirectory, hash + ".ps1");
        var statePath = Path.Combine(RuleDirectory, hash + ".state");
        if (File.Exists(configPath) || File.Exists(scriptPath))
            throw new InvalidOperationException("이 실행 파일에는 이미 규칙이 있습니다. '규칙 관리'에서 기존 규칙을 먼저 확인하세요.");

        Directory.CreateDirectory(RuleDirectory);
        var rule = new TetheringRule(taskName, processName, fullPath, BlockedSsid, configPath, scriptPath, statePath);
        var configuration = JsonSerializer.Serialize(new
        {
            rule.TaskName,
            rule.ExecutablePath,
            rule.ProcessName,
            rule.BlockedSsid
        }, new JsonSerializerOptions { WriteIndented = true });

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

        try
        {
            RunSchtasks("/Run", "/TN", rule.TaskName);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"작업은 등록했지만 즉시 실행 요청에 실패했습니다. 네트워크 변경 시 다시 실행됩니다.\n{ex.Message}",
                ex);
        }

        return rule;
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

        var remove = new Button { Text = "선택 규칙 제거", AutoSize = true, Enabled = false };
        var close = new Button { Text = "닫기", AutoSize = true, DialogResult = DialogResult.Cancel };
        list.SelectedIndexChanged += (_, _) => remove.Enabled = list.SelectedItem is TetheringRule;
        remove.Click += (_, _) =>
        {
            if (list.SelectedItem is not TetheringRule selected) return;
            var answer = MessageBox.Show(
                dialog,
                $"다음 예약 작업과 규칙 파일을 제거할까요?\n\n{selected.ProcessName}\n{selected.ExecutablePath}",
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

        return Directory.GetFiles(RuleDirectory, "*.json")
            .Select(ReadRule)
            .OrderBy(x => x.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static TetheringRule ReadRule(string configPath)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(configPath, Encoding.UTF8));
        var root = document.RootElement;
        var taskName = root.GetProperty("TaskName").GetString();
        var processName = root.GetProperty("ProcessName").GetString();
        var executablePath = root.GetProperty("ExecutablePath").GetString();
        var blockedSsid = root.GetProperty("BlockedSsid").GetString();
        var stem = Path.GetFileNameWithoutExtension(configPath);
        if (string.IsNullOrWhiteSpace(taskName) ||
            !taskName.Equals(TaskNamePrefix + stem, StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(processName) ||
            string.IsNullOrWhiteSpace(executablePath) ||
            string.IsNullOrWhiteSpace(blockedSsid))
        {
            throw new InvalidDataException($"규칙 설정 파일의 내용이 올바르지 않습니다: {configPath}");
        }

        return new TetheringRule(
            taskName,
            processName,
            executablePath,
            blockedSsid,
            configPath,
            Path.Combine(RuleDirectory, stem + ".ps1"),
            Path.Combine(RuleDirectory, stem + ".state"));
    }

    private static void Remove(TetheringRule rule)
    {
        if (!rule.TaskName.StartsWith(TaskNamePrefix, StringComparison.Ordinal))
            throw new InvalidOperationException("NetMon 규칙으로 확인되지 않은 작업입니다.");

        RunSchtasks("/Delete", "/TN", rule.TaskName, "/F");
        if (File.Exists(rule.ConfigPath)) File.Delete(rule.ConfigPath);
        if (File.Exists(rule.StatePath)) File.Delete(rule.StatePath);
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
                        $"Stops {rule.ProcessName} on the configured tethered or metered network and restarts it when unrestricted.")),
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
            startInfo.ArgumentList.Add(argument);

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
