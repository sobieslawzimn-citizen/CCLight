using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using CClight.Junk;
using Xunit;

namespace CClight.Tests
{
    public sealed class JunkCleanerTests : IDisposable
    {
        private readonly string _tempRoot;

        public JunkCleanerTests()
        {
            _tempRoot = Path.Combine(Path.GetTempPath(), "CClight_JunkTests_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_tempRoot);
        }

        public void Dispose()
        {
            try
            {
                // Remove junctions safely before deleting directory tree.
                if (Directory.Exists(_tempRoot))
                {
                    foreach (var dir in Directory.GetDirectories(_tempRoot))
                    {
                        var di = new DirectoryInfo(dir);
                        if ((di.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            di.Delete(false);
                        }
                    }

                    Directory.Delete(_tempRoot, recursive: true);
                }
            }
            catch
            {
                // Ignore test cleanup errors.
            }
        }

        [Fact]
        public async Task ScanAsync_SkipsFilesYoungerThanMinAgeHours_AndIncludesOlderOnes()
        {
            string freshFile = Path.Combine(_tempRoot, "fresh.tmp");
            string oldFile = Path.Combine(_tempRoot, "old.tmp");
            File.WriteAllText(freshFile, "fresh");
            File.WriteAllText(oldFile, "old-content");

            DateTime nowUtc = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
            File.SetCreationTimeUtc(freshFile, nowUtc.AddHours(-2));
            File.SetLastWriteTimeUtc(freshFile, nowUtc.AddHours(-2));

            File.SetCreationTimeUtc(oldFile, nowUtc.AddHours(-30));
            File.SetLastWriteTimeUtc(oldFile, nowUtc.AddHours(-30));

            var rule = new JunkRule
            {
                Id = "test_temp",
                Tier = "basic",
                Category = "Windows",
                Name = "Test Temp",
                Paths = new List<string> { _tempRoot },
                IncludePatterns = new List<string> { "*.tmp" },
                ExcludePatterns = new List<string>(),
                MinAgeHours = 24,
                EnabledByDefault = true
            };

            var scanner = new JunkScanner();
            var result = await scanner.ScanAsync(new[] { rule }, CancellationToken.None, utcNowOverride: nowUtc);

            Assert.Single(result.Findings);
            Assert.Equal(oldFile, result.Findings[0].FullPath);
            Assert.Contains(result.Skipped, s => s.Path == freshFile && s.Reason == JunkSkipReason.TooFresh);
        }

        [Fact]
        public async Task ScanAndClean_IgnoresReparsePointJunctions()
        {
            string scanDir = Path.Combine(_tempRoot, "scan");
            string outsideDir = Path.Combine(_tempRoot, "outside");
            Directory.CreateDirectory(scanDir);
            Directory.CreateDirectory(outsideDir);

            string outsideFile = Path.Combine(outsideDir, "precious.log");
            File.WriteAllText(outsideFile, "do not delete");

            string junctionPath = Path.Combine(scanDir, "linked_outside");
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = string.Format("/c mklink /J \"{0}\" \"{1}\"", junctionPath, outsideDir),
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using (var p = Process.Start(psi))
            {
                p.WaitForExit();
                Assert.Equal(0, p.ExitCode);
            }

            var rule = new JunkRule
            {
                Id = "test_reparse",
                Tier = "basic",
                Category = "Windows",
                Name = "Reparse Guard Test",
                Paths = new List<string> { scanDir },
                IncludePatterns = new List<string> { "*" },
                ExcludePatterns = new List<string>(),
                MinAgeHours = 0,
                EnabledByDefault = true
            };

            var scanner = new JunkScanner();
            var result = await scanner.ScanAsync(new[] { rule }, CancellationToken.None);

            Assert.Empty(result.Findings);
            Assert.Contains(result.Skipped, s => s.Reason == JunkSkipReason.ReparsePoint && s.Path == junctionPath);
            Assert.True(File.Exists(outsideFile));
        }

        [Fact]
        public async Task CleanAsync_HandlesLockedFileWithoutThrowing_AndLogsSkippedInUse()
        {
            string lockedFile = Path.Combine(_tempRoot, "locked.log");
            File.WriteAllText(lockedFile, "locked-data");

            var rule = new JunkRule
            {
                Id = "test_locked",
                Tier = "basic",
                Category = "Windows",
                Name = "Locked Test",
                Paths = new List<string> { _tempRoot },
                IncludePatterns = new List<string> { "*.log" },
                ExcludePatterns = new List<string>(),
                MinAgeHours = 0,
                EnabledByDefault = true
            };
            var ruleMap = new Dictionary<string, JunkRule> { { rule.Id, rule } };

            using (var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var finding = new JunkFinding
                {
                    RuleId = rule.Id,
                    Category = rule.Category,
                    RuleName = rule.Name,
                    FullPath = lockedFile,
                    SizeBytes = lockStream.Length,
                    IsSelected = true
                };

                var cleaner = new JunkCleaner();
                var report = await cleaner.CleanAsync(new[] { finding }, ruleMap, CancellationToken.None);

                Assert.Equal(0, report.DeletedCount);
                Assert.Equal(1, report.SkippedInUseCount);
                Assert.Contains(report.Skipped, s => s.Path == lockedFile && s.Reason == JunkSkipReason.InUseOrLocked && s.Message.Contains("w użyciu"));
            }

            Assert.True(File.Exists(lockedFile));
        }

        [Fact]
        public async Task ScanAndClean_CompletelyBlocksIntermediateTierRules()
        {
            string targetFile = Path.Combine(_tempRoot, "wu_cache.bin");
            File.WriteAllText(targetFile, "cache");

            var intermediateRule = new JunkRule
            {
                Id = "interm_test",
                Tier = "intermediate",
                Category = "Windows",
                Name = "Intermediate Rule",
                Paths = new List<string> { _tempRoot },
                IncludePatterns = new List<string> { "*" },
                ExcludePatterns = new List<string>(),
                MinAgeHours = 0,
                EnabledByDefault = true
            };

            var scanner = new JunkScanner();
            var scanResult = await scanner.ScanAsync(new[] { intermediateRule }, CancellationToken.None);

            Assert.Empty(scanResult.Findings);
            Assert.Contains(scanResult.Skipped, s => s.RuleId == "interm_test" && s.Reason == JunkSkipReason.BlockedTier);

            // Even if someone constructs a JunkFinding manually, JunkCleaner must still block it.
            var manualFinding = new JunkFinding
            {
                RuleId = "interm_test",
                Category = "Windows",
                RuleName = "Intermediate Rule",
                FullPath = targetFile,
                SizeBytes = 5,
                IsSelected = true
            };
            var ruleMap = new Dictionary<string, JunkRule> { { "interm_test", intermediateRule } };

            var cleaner = new JunkCleaner();
            var cleanReport = await cleaner.CleanAsync(new[] { manualFinding }, ruleMap, CancellationToken.None);

            Assert.Equal(0, cleanReport.DeletedCount);
            Assert.Equal(1, cleanReport.SkippedBlockedTierCount);
            Assert.True(File.Exists(targetFile));
        }
    }
}
