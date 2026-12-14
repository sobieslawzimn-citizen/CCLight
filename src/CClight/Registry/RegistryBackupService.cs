using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;
using System.Threading.Tasks;
using CClight.Core;
using Microsoft.Win32;

namespace CClight.Registry
{
    public sealed class RegValueSnapshot
    {
        public string Name { get; set; }
        public RegistryValueKind Kind { get; set; }
        public object Data { get; set; }
    }

    public sealed class RegKeySnapshot
    {
        public string FullKeyPath { get; set; }
        public List<RegValueSnapshot> Values { get; set; } = new List<RegValueSnapshot>();
    }

    /// <summary>
    /// Creates mandatory UTF-16 LE .reg backups before registry modifications, restores backups
    /// via reg.exe import, and optionally creates Windows System Restore points via WMI.
    /// </summary>
    public sealed class RegistryBackupService
    {
        private const string RegFileHeader = "Windows Registry Editor Version 5.00";
        private readonly string _backupsDirectory;

        public RegistryBackupService(string backupsDirectory = null)
        {
            _backupsDirectory = string.IsNullOrWhiteSpace(backupsDirectory)
                ? AppPaths.BackupsDirectory
                : backupsDirectory;
        }

        public string BackupsDirectory
        {
            get { return _backupsDirectory; }
        }

        public string CreateBackup(IEnumerable<RegistryFinding> findings)
        {
            var findingList = (findings ?? Enumerable.Empty<RegistryFinding>()).ToList();
            if (findingList.Count == 0)
            {
                throw new InvalidOperationException("Brak wpisów do utworzenia kopii zapasowej.");
            }

            var snapshots = CaptureSnapshots(findingList);
            if (snapshots.Count == 0)
            {
                throw new InvalidOperationException("Nie udało się odczytać żadnego klucza rejestru do kopii zapasowej.");
            }

            if (!Directory.Exists(_backupsDirectory))
            {
                Directory.CreateDirectory(_backupsDirectory);
            }

            string fileName = string.Format("reg_backup_{0:yyyyMMdd_HHmmss}.reg", DateTime.Now);
            string fullPath = Path.Combine(_backupsDirectory, fileName);

            // Avoid overwriting if multiple backups are generated within the same second.
            int suffix = 1;
            while (File.Exists(fullPath))
            {
                fileName = string.Format("reg_backup_{0:yyyyMMdd_HHmmss}_{1}.reg", DateTime.Now, suffix++);
                fullPath = Path.Combine(_backupsDirectory, fileName);
            }

            string content = ExportToRegContent(snapshots);
            // UTF-16 LE with BOM is required for Windows Registry Editor Version 5.00.
            var utf16LeBom = new UnicodeEncoding(bigEndian: false, byteOrderMark: true);
            File.WriteAllText(fullPath, content, utf16LeBom);

            var info = new FileInfo(fullPath);
            if (!info.Exists || info.Length <= 0)
            {
                DiagnosticsLogService.LogError("Weryfikacja pliku kopii zapasowej nie powiodła się (rozmiar 0 B): " + fullPath);
                throw new IOException("Weryfikacja pliku kopii zapasowej nie powiodła się (rozmiar 0 bajtów).");
            }

            DiagnosticsLogService.LogInfo(string.Format("Utworzono backup rejestru: {0} ({1} B)", fullPath, info.Length));
            return fullPath;
        }

        public static string ExportToRegContent(IEnumerable<RegKeySnapshot> snapshots)
        {
            var sb = new StringBuilder();
            sb.Append(RegFileHeader).Append("\r\n\r\n");

            if (snapshots != null)
            {
                foreach (var snap in snapshots)
                {
                    if (snap == null || string.IsNullOrWhiteSpace(snap.FullKeyPath)) continue;

                    sb.Append('[').Append(snap.FullKeyPath).Append("]\r\n");
                    if (snap.Values != null)
                    {
                        foreach (var val in snap.Values)
                        {
                            sb.Append(FormatRegValueLine(val)).Append("\r\n");
                        }
                    }
                    sb.Append("\r\n");
                }
            }

            return sb.ToString();
        }

        private static List<RegKeySnapshot> CaptureSnapshots(List<RegistryFinding> findings)
        {
            var result = new List<RegKeySnapshot>();
            var keyCache = new Dictionary<string, RegKeySnapshot>(StringComparer.OrdinalIgnoreCase);

            foreach (var f in findings)
            {
                using (var baseKey = RegistryKey.OpenBaseKey(f.Hive, f.View))
                using (var key = baseKey.OpenSubKey(f.SubKeyPath, writable: false))
                {
                    if (key == null) continue;

                    if (f.DeleteWholeKey)
                    {
                        CaptureRecursive(key, f.FullRegPath, keyCache, result);
                    }
                    else if (!string.IsNullOrEmpty(f.ValueName))
                    {
                        object raw = key.GetValue(f.ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                        if (raw == null) continue;

                        RegistryValueKind kind = key.GetValueKind(f.ValueName);
                        RegKeySnapshot snap;
                        if (!keyCache.TryGetValue(f.FullRegPath, out snap))
                        {
                            snap = new RegKeySnapshot { FullKeyPath = f.FullRegPath };
                            keyCache[f.FullRegPath] = snap;
                            result.Add(snap);
                        }

                        if (!snap.Values.Any(v => string.Equals(v.Name, f.ValueName, StringComparison.OrdinalIgnoreCase)))
                        {
                            snap.Values.Add(new RegValueSnapshot
                            {
                                Name = f.ValueName,
                                Kind = kind,
                                Data = raw
                            });
                        }
                    }
                }
            }

            return result;
        }

        private static void CaptureRecursive(
            RegistryKey key,
            string fullRegPath,
            Dictionary<string, RegKeySnapshot> keyCache,
            List<RegKeySnapshot> result)
        {
            RegKeySnapshot snap;
            if (!keyCache.TryGetValue(fullRegPath, out snap))
            {
                snap = new RegKeySnapshot { FullKeyPath = fullRegPath };
                keyCache[fullRegPath] = snap;
                result.Add(snap);
            }

            foreach (string valueName in key.GetValueNames())
            {
                object raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (raw == null) continue;

                RegistryValueKind kind = key.GetValueKind(valueName);
                if (!snap.Values.Any(v => string.Equals(v.Name, valueName, StringComparison.OrdinalIgnoreCase)))
                {
                    snap.Values.Add(new RegValueSnapshot
                    {
                        Name = valueName,
                        Kind = kind,
                        Data = raw
                    });
                }
            }

            foreach (string childName in key.GetSubKeyNames())
            {
                try
                {
                    using (var childKey = key.OpenSubKey(childName, writable: false))
                    {
                        if (childKey != null)
                        {
                            CaptureRecursive(childKey, fullRegPath + "\\" + childName, keyCache, result);
                        }
                    }
                }
                catch
                {
                    // Ignore unreadable nested subkeys.
                }
            }
        }

        private static string FormatRegValueLine(RegValueSnapshot val)
        {
            string namePart = string.IsNullOrEmpty(val.Name)
                ? "@"
                : "\"" + EscapeRegString(val.Name) + "\"";

            switch (val.Kind)
            {
                case RegistryValueKind.String:
                    return string.Format("{0}=\"{1}\"", namePart, EscapeRegString(Convert.ToString(val.Data) ?? string.Empty));

                case RegistryValueKind.DWord:
                    uint dw = unchecked((uint)Convert.ToInt32(val.Data, CultureInfo.InvariantCulture));
                    return string.Format("{0}=dword:{1:x8}", namePart, dw);

                case RegistryValueKind.QWord:
                    ulong qw = unchecked((ulong)Convert.ToInt64(val.Data, CultureInfo.InvariantCulture));
                    return string.Format("{0}=hex(b):{1}", namePart, FormatBytesHex(BitConverter.GetBytes(qw)));

                case RegistryValueKind.ExpandString:
                    byte[] expBytes = Encoding.Unicode.GetBytes((Convert.ToString(val.Data) ?? string.Empty) + "\0");
                    return string.Format("{0}=hex(2):{1}", namePart, FormatBytesHex(expBytes));

                case RegistryValueKind.MultiString:
                    var arr = val.Data as string[] ?? new string[0];
                    string joined = arr.Length == 0 ? "\0" : (string.Join("\0", arr) + "\0\0");
                    byte[] multiBytes = Encoding.Unicode.GetBytes(joined);
                    return string.Format("{0}=hex(7):{1}", namePart, FormatBytesHex(multiBytes));

                case RegistryValueKind.Binary:
                    byte[] bin = val.Data as byte[] ?? new byte[0];
                    return string.Format("{0}=hex:{1}", namePart, FormatBytesHex(bin));

                default:
                    byte[] fallback = val.Data as byte[] ?? Encoding.Unicode.GetBytes((Convert.ToString(val.Data) ?? string.Empty) + "\0");
                    return string.Format("{0}=hex:{1}", namePart, FormatBytesHex(fallback));
            }
        }

        private static string EscapeRegString(string input)
        {
            return (input ?? string.Empty)
                .Replace("\\", "\\\\")
                .Replace("\"", "\\\"");
        }

        private static string FormatBytesHex(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0)
            {
                return string.Empty;
            }

            var sb = new StringBuilder(bytes.Length * 3);
            for (int i = 0; i < bytes.Length; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }

        public List<BackupFileInfo> ListBackups()
        {
            var list = new List<BackupFileInfo>();
            try
            {
                if (!Directory.Exists(_backupsDirectory))
                {
                    return list;
                }

                var dir = new DirectoryInfo(_backupsDirectory);
                foreach (var file in dir.GetFiles("*.reg").OrderByDescending(f => f.LastWriteTimeUtc))
                {
                    try
                    {
                        list.Add(new BackupFileInfo
                        {
                            FileName = file.Name,
                            FullPath = file.FullName,
                            CreatedLocal = file.LastWriteTime,
                            SizeBytes = file.Length
                        });
                    }
                    catch (Exception ex)
                    {
                        DiagnosticsLogService.LogError("Nie udało się odczytać metadanych pliku backupu: " + file.FullName, ex);
                    }
                }
            }
            catch (Exception ex)
            {
                DiagnosticsLogService.LogError("Błąd listowania katalogu kopii zapasowych: " + _backupsDirectory, ex);
            }

            return list;
        }

        public Task<Tuple<bool, string>> RestoreBackupAsync(string regFilePath)
        {
            return Task.Run(() =>
            {
                if (string.IsNullOrWhiteSpace(regFilePath) || !File.Exists(regFilePath))
                {
                    DiagnosticsLogService.LogError("Próba przywrócenia nieistniejącego pliku backupu: " + regFilePath);
                    return Tuple.Create(false, "Plik kopii zapasowej nie istnieje.");
                }

                string regExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "reg.exe");
                var psi = new ProcessStartInfo
                {
                    FileName = File.Exists(regExe) ? regExe : "reg.exe",
                    Arguments = string.Format("import \"{0}\"", regFilePath),
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                using (var proc = Process.Start(psi))
                {
                    if (proc == null)
                    {
                        DiagnosticsLogService.LogError("Nie udało się uruchomić reg.exe przy przywracaniu: " + regFilePath);
                        return Tuple.Create(false, "Nie udało się uruchomić reg.exe.");
                    }

                    string stdout = proc.StandardOutput.ReadToEnd();
                    string stderr = proc.StandardError.ReadToEnd();
                    proc.WaitForExit();

                    if (proc.ExitCode == 0)
                    {
                        DiagnosticsLogService.LogInfo("Przywrócono kopię zapasową rejestru: " + regFilePath);
                        return Tuple.Create(true, "Kopia zapasowa została pomyślnie przywrócona.");
                    }

                    string details = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
                    string errMsg = string.Format("Błąd przywracania (kod {0}): {1}", proc.ExitCode, details.Trim());
                    DiagnosticsLogService.LogError(errMsg + " | Plik: " + regFilePath);
                    return Tuple.Create(false, errMsg);
                }
            });
        }

        public static Task<Tuple<bool, string>> TryCreateSystemRestorePointAsync(string description = "CClight Safe Registry Backup")
        {
            return Task.Run(() => TryCreateSystemRestorePoint(description));
        }

        public static Tuple<bool, string> TryCreateSystemRestorePoint(string description = "CClight Safe Registry Backup")
        {
            try
            {
                var scope = new ManagementScope(@"\\.\root\default");
                scope.Connect();

                using (var restoreClass = new ManagementClass(scope, new ManagementPath("SystemRestore"), null))
                using (var inParams = restoreClass.GetMethodParameters("CreateRestorePoint"))
                {
                    inParams["Description"] = string.IsNullOrWhiteSpace(description) ? "CClight Registry Backup" : description;
                    inParams["RestorePointType"] = 12; // MODIFY_SETTINGS
                    inParams["EventType"] = 100;       // BEGIN_SYSTEM_CHANGE

                    using (var outParams = restoreClass.InvokeMethod("CreateRestorePoint", inParams, null))
                    {
                        uint ret = outParams != null && outParams["ReturnValue"] != null
                            ? Convert.ToUInt32(outParams["ReturnValue"], CultureInfo.InvariantCulture)
                            : 1u;

                        if (ret == 0)
                        {
                            return Tuple.Create(true, "Utworzono Punkt Przywracania Systemu.");
                        }

                        if (ret == 1058)
                        {
                            return Tuple.Create(false, "Ochrona Systemu (Przywracanie Systemu) jest wyłączona na tym dysku lub usługa jest wyłączona.");
                        }

                        return Tuple.Create(false, string.Format("Nie udało się utworzyć Punktu Przywracania (kod WMI: {0}). Upewnij się, że Ochrona Systemu jest włączona.", ret));
                    }
                }
            }
            catch (ManagementException ex)
            {
                return Tuple.Create(false, string.Format("Ochrona Systemu jest wyłączona lub niedostępna ({0}).", ex.Message));
            }
            catch (UnauthorizedAccessException)
            {
                return Tuple.Create(false, "Brak uprawnień administratora do utworzenia Punktu Przywracania Systemu.");
            }
            catch (Exception ex)
            {
                return Tuple.Create(false, string.Format("Błąd tworzenia Punktu Przywracania: {0}", ex.Message));
            }
        }
    }
}
