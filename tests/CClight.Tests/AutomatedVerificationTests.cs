using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using CClight.Core;
using CClight.Junk;
using CClight.Registry;
using CClight.UI;
using Microsoft.Win32;
using Xunit;

namespace CClight.Tests
{
    public sealed class AutomatedVerificationTests
    {
        [Fact]
        public void WorkingDirectoryIsolationTest()
        {
            string originalCwd = Environment.CurrentDirectory;
            string expectedBase = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd('\\');
            string system32 = Path.GetFullPath(Environment.SystemDirectory).TrimEnd('\\');

            try
            {
                Environment.CurrentDirectory = system32;

                Assert.StartsWith(expectedBase, Path.GetFullPath(AppPaths.RulesFilePath), StringComparison.OrdinalIgnoreCase);
                Assert.StartsWith(expectedBase, Path.GetFullPath(AppPaths.ExclusionsFilePath), StringComparison.OrdinalIgnoreCase);
                Assert.StartsWith(expectedBase, Path.GetFullPath(AppPaths.BackupsDirectory), StringComparison.OrdinalIgnoreCase);

                Assert.DoesNotContain(system32, AppPaths.RulesFilePath, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(system32, AppPaths.ExclusionsFilePath, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(system32, AppPaths.BackupsDirectory, StringComparison.OrdinalIgnoreCase);

                var ruleSet = JunkRuleLoader.LoadFromFile();
                Assert.NotNull(ruleSet);
                Assert.NotEmpty(ruleSet.Rules);

                var backupSvc = new RegistryBackupService();
                Assert.StartsWith(expectedBase, Path.GetFullPath(backupSvc.BackupsDirectory), StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                Environment.CurrentDirectory = originalCwd;
            }
        }

        [Fact]
        public async Task JunkSandboxEndToEndTest()
        {
            string sandboxRoot = Path.Combine(Path.GetTempPath(), "CClight_AutoVerify_" + Guid.NewGuid().ToString("N"));
            string scanDir = Path.Combine(sandboxRoot, "scan");
            string outsideDir = Path.Combine(sandboxRoot, "outside");
            string junctionPath = Path.Combine(scanDir, "linked_outside");

            Directory.CreateDirectory(scanDir);
            Directory.CreateDirectory(outsideDir);

            string oldFile = Path.Combine(scanDir, "old.tmp");
            string freshFile = Path.Combine(scanDir, "fresh.tmp");
            string lockedFile = Path.Combine(scanDir, "locked.tmp");
            string outsideFile = Path.Combine(outsideDir, "keep.tmp");

            File.WriteAllText(oldFile, "old-junk");
            File.WriteAllText(freshFile, "fresh-junk");
            File.WriteAllText(lockedFile, "locked-junk");
            File.WriteAllText(outsideFile, "outside-precious");

            DateTime nowUtc = DateTime.UtcNow;
            File.SetCreationTimeUtc(oldFile, nowUtc.AddHours(-48));
            File.SetLastWriteTimeUtc(oldFile, nowUtc.AddHours(-48));

            File.SetCreationTimeUtc(lockedFile, nowUtc.AddHours(-48));
            File.SetLastWriteTimeUtc(lockedFile, nowUtc.AddHours(-48));

            File.SetCreationTimeUtc(freshFile, nowUtc);
            File.SetLastWriteTimeUtc(freshFile, nowUtc);

            var mklinkPsi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = string.Format("/c mklink /J \"{0}\" \"{1}\"", junctionPath, outsideDir),
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using (var proc = Process.Start(mklinkPsi))
            {
                proc.WaitForExit();
                Assert.Equal(0, proc.ExitCode);
            }

            try
            {
                var rule = new JunkRule
                {
                    Id = "sandbox_rule",
                    Tier = "basic",
                    Category = "Sandbox",
                    Name = "Sandbox Test",
                    Paths = new List<string> { scanDir },
                    IncludePatterns = new List<string> { "*.tmp" },
                    ExcludePatterns = new List<string>(),
                    MinAgeHours = 24,
                    EnabledByDefault = true
                };
                var ruleMap = new Dictionary<string, JunkRule> { { rule.Id, rule } };

                var scanner = new JunkScanner();
                var cleaner = new JunkCleaner();

                using (var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    var scanResult = await scanner.ScanAsync(new[] { rule }, CancellationToken.None, utcNowOverride: nowUtc);

                    Assert.Contains(scanResult.Findings, f => string.Equals(f.FullPath, oldFile, StringComparison.OrdinalIgnoreCase));
                    Assert.DoesNotContain(scanResult.Findings, f => string.Equals(f.FullPath, freshFile, StringComparison.OrdinalIgnoreCase));
                    Assert.DoesNotContain(scanResult.Findings, f => string.Equals(f.FullPath, outsideFile, StringComparison.OrdinalIgnoreCase));
                    Assert.Contains(scanResult.Skipped, s => s.Reason == JunkSkipReason.TooFresh && s.Path == freshFile);
                    Assert.Contains(scanResult.Skipped, s => s.Reason == JunkSkipReason.ReparsePoint && s.Path == junctionPath);

                    var cleanReport = await cleaner.CleanAsync(scanResult.Findings, ruleMap, CancellationToken.None, utcNowOverride: nowUtc);

                    Assert.Equal(1, cleanReport.DeletedCount);
                    Assert.Equal(1, cleanReport.SkippedInUseCount);
                    Assert.Contains(cleanReport.Skipped, s => s.Reason == JunkSkipReason.InUseOrLocked && s.Path == lockedFile);
                }

                Assert.False(File.Exists(oldFile));
                Assert.True(File.Exists(freshFile));
                Assert.True(File.Exists(lockedFile));
                Assert.True(File.Exists(outsideFile));
            }
            finally
            {
                try
                {
                    if (Directory.Exists(junctionPath))
                    {
                        new DirectoryInfo(junctionPath).Delete(false);
                    }
                    if (Directory.Exists(sandboxRoot))
                    {
                        Directory.Delete(sandboxRoot, recursive: true);
                    }
                }
                catch
                {
                    // Best-effort sandbox cleanup.
                }
            }
        }

        [Fact]
        public async Task RegistryRoundTripBackupRestoreTest()
        {
            string guid = Guid.NewGuid().ToString("N");
            string subKeyPath = @"Software\CClight_AutoVerify_" + guid;
            string sandboxBackupDir = Path.Combine(Path.GetTempPath(), "CClight_AutoVerify_" + guid, "Backups");
            var view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32;

            string specialValueName = @"Path\With\""Quote";
            string strVal = @"C:\Test\Folder\""Quoted""\app.exe";
            string expVal = @"%SystemRoot%\System32\notepad.exe";
            int dwordVal = unchecked((int)0x12345678);
            long qwordVal = 0x0102030405060708L;
            byte[] binVal = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42 };
            string[] multiVal = new[] { "FirstLine", @"Second\Line", "Third\"Quote\"" };

            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
                using (var testKey = baseKey.CreateSubKey(subKeyPath, true))
                {
                    Assert.NotNull(testKey);
                    testKey.SetValue(string.Empty, "DefaultKeyData", RegistryValueKind.String);
                    testKey.SetValue(specialValueName, strVal, RegistryValueKind.String);
                    testKey.SetValue("ExpVal", expVal, RegistryValueKind.ExpandString);
                    testKey.SetValue("DwordVal", dwordVal, RegistryValueKind.DWord);
                    testKey.SetValue("QwordVal", qwordVal, RegistryValueKind.QWord);
                    testKey.SetValue("BinVal", binVal, RegistryValueKind.Binary);
                    testKey.SetValue("MultiVal", multiVal, RegistryValueKind.MultiString);
                }

                var finding = new RegistryFinding
                {
                    CategoryId = "SandboxTest",
                    CategoryName = "Sandbox Test",
                    Tier = CleaningTier.Basic,
                    Hive = RegistryHive.CurrentUser,
                    View = view,
                    SubKeyPath = subKeyPath,
                    DeleteWholeKey = true
                };

                var backupService = new RegistryBackupService(sandboxBackupDir);
                string regPath = backupService.CreateBackup(new[] { finding });

                var regFileInfo = new FileInfo(regPath);
                Assert.True(regFileInfo.Exists);
                Assert.True(regFileInfo.Length > 0);

                byte[] headerBytes = File.ReadAllBytes(regPath);
                Assert.True(headerBytes.Length >= 4);
                Assert.Equal(0xFF, headerBytes[0]);
                Assert.Equal(0xFE, headerBytes[1]);

                string regText = File.ReadAllText(regPath);
                Assert.StartsWith("Windows Registry Editor Version 5.00", regText);

                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
                {
                    baseKey.DeleteSubKeyTree(subKeyPath, throwOnMissingSubKey: true);
                    using (var deletedCheck = baseKey.OpenSubKey(subKeyPath, writable: false))
                    {
                        Assert.Null(deletedCheck);
                    }
                }

                var restoreResult = await backupService.RestoreBackupAsync(regPath);
                Assert.True(restoreResult.Item1, restoreResult.Item2);

                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
                using (var restoredKey = baseKey.OpenSubKey(subKeyPath, writable: false))
                {
                    Assert.NotNull(restoredKey);

                    Assert.Equal(RegistryValueKind.String, restoredKey.GetValueKind(string.Empty));
                    Assert.Equal("DefaultKeyData", restoredKey.GetValue(string.Empty) as string);

                    Assert.Equal(RegistryValueKind.String, restoredKey.GetValueKind(specialValueName));
                    Assert.Equal(strVal, restoredKey.GetValue(specialValueName) as string);

                    Assert.Equal(RegistryValueKind.ExpandString, restoredKey.GetValueKind("ExpVal"));
                    Assert.Equal(expVal, restoredKey.GetValue("ExpVal", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string);

                    Assert.Equal(RegistryValueKind.DWord, restoredKey.GetValueKind("DwordVal"));
                    Assert.Equal(dwordVal, Convert.ToInt32(restoredKey.GetValue("DwordVal")));

                    Assert.Equal(RegistryValueKind.QWord, restoredKey.GetValueKind("QwordVal"));
                    Assert.Equal(qwordVal, Convert.ToInt64(restoredKey.GetValue("QwordVal")));

                    Assert.Equal(RegistryValueKind.Binary, restoredKey.GetValueKind("BinVal"));
                    Assert.Equal(binVal, restoredKey.GetValue("BinVal") as byte[]);

                    Assert.Equal(RegistryValueKind.MultiString, restoredKey.GetValueKind("MultiVal"));
                    Assert.Equal(multiVal, restoredKey.GetValue("MultiVal") as string[]);
                }
            }
            finally
            {
                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
                    {
                        baseKey.DeleteSubKeyTree(subKeyPath, throwOnMissingSubKey: false);
                    }
                }
                catch
                {
                    // Ignore cleanup errors.
                }

                try
                {
                    string parentTemp = Path.GetDirectoryName(sandboxBackupDir);
                    if (!string.IsNullOrEmpty(parentTemp) && Directory.Exists(parentTemp))
                    {
                        Directory.Delete(parentTemp, recursive: true);
                    }
                }
                catch
                {
                    // Ignore cleanup errors.
                }
            }
        }

        [Fact]
        public async Task BasicRegistryDryRunSmokeTest()
        {
            string tempExclusions = Path.Combine(Path.GetTempPath(), "CClight_AutoVerify_excl_" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                var exclusions = new ExclusionsService(tempExclusions);
                var scanner = new RegistryScanner(exclusions);

                var basicCategoryIds = scanner.GetAllCategories()
                    .Where(c => c.Tier == CleaningTier.Basic)
                    .Select(c => c.Id)
                    .ToList();

                Assert.Equal(6, basicCategoryIds.Count);

                var sw = Stopwatch.StartNew();
                var result = await scanner.ScanAsync(basicCategoryIds, CancellationToken.None);
                sw.Stop();

                Assert.NotNull(result);
                Assert.True(sw.ElapsedMilliseconds >= 0);
                Assert.DoesNotContain(result.Findings, f => f.Tier == CleaningTier.Intermediate);
                Assert.DoesNotContain(result.Findings, f => SafetyWhitelist.IsProtected(f.FullRegPath, f.ValueName, f.ValueData));
            }
            finally
            {
                if (File.Exists(tempExclusions))
                {
                    File.Delete(tempExclusions);
                }
            }
        }

        [Fact]
        public void WpfUiAndThemesSmokeTest()
        {
            ExceptionDispatchInfo captured = null;

            var thread = new Thread(() =>
            {
                try
                {
                    if (Application.Current == null)
                    {
                        var app = new CClight.App();
                        app.InitializeComponent();
                        app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                    }

                    var lightDict = ThemeManager.LoadThemeDictionary(false);
                    var darkDict = ThemeManager.LoadThemeDictionary(true);

                    string[] requiredKeys =
                    {
                        "BgWindowBrush",
                        "BgSurfaceBrush",
                        "BgSubtleBrush",
                        "BgHoverBrush",
                        "BorderBrushMain",
                        "TextPrimaryBrush",
                        "TextSecondaryBrush",
                        "TextMutedBrush",
                        "AccentBrush",
                        "AccentHoverBrush",
                        "AccentForegroundBrush",
                        "DangerBrush",
                        "DangerHoverBrush",
                        "DangerForegroundBrush",
                        "PillActiveBgBrush",
                        "PillActiveFgBrush",
                        "BadgeBgBrush",
                        "RowAltBrush",
                        "SelectionBgBrush"
                    };

                    foreach (string key in requiredKeys)
                    {
                        Assert.True(lightDict.Contains(key), "Missing key in LightTheme.xaml: " + key);
                        Assert.True(darkDict.Contains(key), "Missing key in DarkTheme.xaml: " + key);
                    }

                    var mainWindow = new MainWindow();
                    var exclusionsWindow = new ExclusionsWindow(
                        new ExclusionsService(Path.Combine(Path.GetTempPath(), "CClight_UiTest_" + Guid.NewGuid().ToString("N") + ".json")));

                    ThemeManager.ApplyTheme(true);
                    Assert.True(ThemeManager.IsDark);

                    ThemeManager.ApplyTheme(false);
                    Assert.False(ThemeManager.IsDark);

                    exclusionsWindow.Close();
                    mainWindow.Close();
                }
                catch (Exception ex)
                {
                    captured = ExceptionDispatchInfo.Capture(ex);
                }
            });

            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            thread.Join();

            if (captured != null)
            {
                captured.Throw();
            }
        }

        [Fact]
        public void BackupsList_ReturnsSavedRegBackup_WithNameSizeAndPath()
        {
            string guid = Guid.NewGuid().ToString("N");
            string subKeyPath = @"Software\CClight_AutoVerify_" + guid;
            string sandboxBackupDir = Path.Combine(Path.GetTempPath(), "CClight_AutoVerify_" + guid, "Backups");
            var view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32;

            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
                using (var testKey = baseKey.CreateSubKey(subKeyPath, true))
                {
                    Assert.NotNull(testKey);
                    testKey.SetValue("Sample", "BackupListTest", RegistryValueKind.String);
                }

                var backupService = new RegistryBackupService(sandboxBackupDir);
                string createdPath = backupService.CreateBackup(new[]
                {
                    new RegistryFinding
                    {
                        CategoryId = "BackupListTest",
                        CategoryName = "Backup List Test",
                        Tier = CleaningTier.Basic,
                        Hive = RegistryHive.CurrentUser,
                        View = view,
                        SubKeyPath = subKeyPath,
                        DeleteWholeKey = true
                    }
                });

                List<BackupFileInfo> list = backupService.ListBackups();
                Assert.Single(list);

                BackupFileInfo entry = list[0];
                Assert.Equal(Path.GetFileName(createdPath), entry.FileName);
                Assert.Equal(Path.GetFullPath(createdPath), Path.GetFullPath(entry.FullPath));
                Assert.True(entry.SizeBytes > 0);
                Assert.False(string.IsNullOrWhiteSpace(entry.DisplaySize));
                Assert.False(string.IsNullOrWhiteSpace(entry.DisplayDate));
            }
            finally
            {
                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
                    {
                        baseKey.DeleteSubKeyTree(subKeyPath, throwOnMissingSubKey: false);
                    }
                }
                catch
                {
                    // Ignore cleanup errors.
                }

                try
                {
                    string parentDir = Path.GetDirectoryName(sandboxBackupDir);
                    if (!string.IsNullOrEmpty(parentDir) && Directory.Exists(parentDir))
                    {
                        Directory.Delete(parentDir, recursive: true);
                    }
                }
                catch
                {
                    // Ignore cleanup errors.
                }
            }
        }

        [Fact]
        public void DiagnosticsLogService_WritesInfoAndErrorEntries_WithoutThrowing()
        {
            string sandboxLogsDir = Path.Combine(Path.GetTempPath(), "CClight_AutoVerify_Logs_" + Guid.NewGuid().ToString("N"));
            try
            {
                var logger = new DiagnosticsLogService(sandboxLogsDir);
                logger.WriteInfo("Testowa wiadomość INFO");
                logger.WriteError("Testowy błąd ERROR", new InvalidOperationException("Symulowany wyjątek"));

                DateTime now = DateTime.Now;
                string dailyLog = logger.GetDailyLogPath(now);
                string errorLog = logger.GetErrorLogPath(now);

                Assert.True(File.Exists(dailyLog));
                Assert.True(File.Exists(errorLog));

                string dailyContent = File.ReadAllText(dailyLog);
                string errorContent = File.ReadAllText(errorLog);

                Assert.Contains("[INFO] Testowa wiadomość INFO", dailyContent);
                Assert.Contains("[ERROR] Testowy błąd ERROR", dailyContent);
                Assert.Contains("Symulowany wyjątek", dailyContent);
                Assert.Contains("[ERROR] Testowy błąd ERROR", errorContent);
                Assert.DoesNotContain("[INFO] Testowa wiadomość INFO", errorContent);
            }
            finally
            {
                try
                {
                    if (Directory.Exists(sandboxLogsDir))
                    {
                        Directory.Delete(sandboxLogsDir, recursive: true);
                    }
                }
                catch
                {
                    // Ignore cleanup errors.
                }
            }
        }
    }
}
