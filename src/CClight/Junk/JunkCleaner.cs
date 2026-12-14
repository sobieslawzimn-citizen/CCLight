using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using CClight.Core;

namespace CClight.Junk
{
    /// <summary>
    /// Executes deletion of scanned junk findings while enforcing tier locks, ReparsePoint checks,
    /// freshness re-validation, and graceful handling of locked files.
    /// </summary>
    public sealed class JunkCleaner
    {
        public Task<JunkCleanReport> CleanAsync(
            IEnumerable<JunkFinding> findings,
            IReadOnlyDictionary<string, JunkRule> ruleMap,
            CancellationToken ct,
            IProgress<JunkScanProgress> progress = null,
            Func<string, bool> isProcessRunning = null,
            DateTime? utcNowOverride = null)
        {
            return Task.Run(() => CleanInternal(findings, ruleMap, ct, progress, isProcessRunning, utcNowOverride), ct);
        }

        private static JunkCleanReport CleanInternal(
            IEnumerable<JunkFinding> findings,
            IReadOnlyDictionary<string, JunkRule> ruleMap,
            CancellationToken ct,
            IProgress<JunkScanProgress> progress,
            Func<string, bool> isProcessRunning,
            DateTime? utcNowOverride)
        {
            var report = new JunkCleanReport();
            if (findings == null)
            {
                return report;
            }

            var selected = findings.Where(f => f != null && f.IsSelected).ToList();
            var processCheck = isProcessRunning ?? JunkScanner.DefaultProcessRunningCheck;
            DateTime nowUtc = utcNowOverride ?? DateTime.UtcNow;

            int total = selected.Count;
            int processed = 0;

            foreach (var item in selected)
            {
                ct.ThrowIfCancellationRequested();

                JunkRule rule = null;
                if (ruleMap != null && !string.IsNullOrEmpty(item.RuleId))
                {
                    ruleMap.TryGetValue(item.RuleId, out rule);
                }

                // Defense-in-depth: never clean items from a locked tier.
                if (rule != null && !FeatureFlags.IsTierAllowed(rule.ParsedTier))
                {
                    report.SkippedBlockedTierCount++;
                    report.Skipped.Add(new JunkSkipEntry
                    {
                        RuleId = item.RuleId,
                        Path = item.FullPath,
                        Reason = JunkSkipReason.BlockedTier,
                        Message = "Pominięto (zablokowany poziom Intermediate)"
                    });
                    processed++;
                    ReportCleanProgress(progress, item.RuleName, processed, total, report);
                    continue;
                }

                if (rule != null && rule.ProcessNames != null && rule.ProcessNames.Count > 0)
                {
                    string running = rule.ProcessNames.FirstOrDefault(p => !string.IsNullOrWhiteSpace(p) && processCheck(p));
                    if (!string.IsNullOrEmpty(running))
                    {
                        report.SkippedInUseCount++;
                        report.Skipped.Add(new JunkSkipEntry
                        {
                            RuleId = item.RuleId,
                            Path = item.FullPath,
                            Reason = JunkSkipReason.BrowserRunning,
                            Message = string.Format("Pominięto (w użyciu: {0})", running)
                        });
                        processed++;
                        ReportCleanProgress(progress, item.RuleName, processed, total, report);
                        continue;
                    }
                }

                if (item.IsRecycleBin)
                {
                    int hr;
                    if (RecycleBinHelper.EmptyRecycleBin(out hr))
                    {
                        report.DeletedCount += item.RecycleBinItemCount > 0 ? (int)Math.Min(int.MaxValue, item.RecycleBinItemCount) : 1;
                        report.DeletedBytes += item.SizeBytes;
                    }
                    else
                    {
                        report.SkippedInUseCount++;
                        report.Skipped.Add(new JunkSkipEntry
                        {
                            RuleId = item.RuleId,
                            Path = item.FullPath,
                            Reason = JunkSkipReason.InUseOrLocked,
                            Message = "Pominięto (w użyciu)"
                        });
                    }

                    processed++;
                    ReportCleanProgress(progress, item.RuleName, processed, total, report);
                    continue;
                }

                try
                {
                    var fileInfo = new FileInfo(item.FullPath);
                    if (!fileInfo.Exists)
                    {
                        report.SkippedOtherCount++;
                        report.Skipped.Add(new JunkSkipEntry
                        {
                            RuleId = item.RuleId,
                            Path = item.FullPath,
                            Reason = JunkSkipReason.NotFound,
                            Message = "Pominięto (już nie istnieje)"
                        });
                        processed++;
                        ReportCleanProgress(progress, item.RuleName, processed, total, report);
                        continue;
                    }

                    if ((fileInfo.Attributes & FileAttributes.ReparsePoint) != 0 || IsAnyParentReparsePoint(fileInfo.Directory))
                    {
                        report.SkippedReparsePointCount++;
                        report.Skipped.Add(new JunkSkipEntry
                        {
                            RuleId = item.RuleId,
                            Path = item.FullPath,
                            Reason = JunkSkipReason.ReparsePoint,
                            Message = "Pominięto (symlink / punkt połączenia)"
                        });
                        processed++;
                        ReportCleanProgress(progress, item.RuleName, processed, total, report);
                        continue;
                    }

                    if (rule != null && rule.MinAgeHours > 0)
                    {
                        DateTime newestUtc = fileInfo.LastWriteTimeUtc > fileInfo.CreationTimeUtc
                            ? fileInfo.LastWriteTimeUtc
                            : fileInfo.CreationTimeUtc;
                        if ((nowUtc - newestUtc).TotalHours < rule.MinAgeHours)
                        {
                            report.SkippedTooFreshCount++;
                            report.Skipped.Add(new JunkSkipEntry
                            {
                                RuleId = item.RuleId,
                                Path = item.FullPath,
                                Reason = JunkSkipReason.TooFresh,
                                Message = string.Format("Pominięto (zbyt świeży < {0}h)", rule.MinAgeHours)
                            });
                            processed++;
                            ReportCleanProgress(progress, item.RuleName, processed, total, report);
                            continue;
                        }
                    }

                    long size = fileInfo.Length;
                    if ((fileInfo.Attributes & FileAttributes.ReadOnly) != 0)
                    {
                        fileInfo.Attributes &= ~FileAttributes.ReadOnly;
                    }

                    fileInfo.Delete();
                    report.DeletedCount++;
                    report.DeletedBytes += size;
                }
                catch (IOException)
                {
                    report.SkippedInUseCount++;
                    report.Skipped.Add(new JunkSkipEntry
                    {
                        RuleId = item.RuleId,
                        Path = item.FullPath,
                        Reason = JunkSkipReason.InUseOrLocked,
                        Message = "Pominięto (w użyciu)"
                    });
                }
                catch (UnauthorizedAccessException)
                {
                    report.SkippedInUseCount++;
                    report.Skipped.Add(new JunkSkipEntry
                    {
                        RuleId = item.RuleId,
                        Path = item.FullPath,
                        Reason = JunkSkipReason.InUseOrLocked,
                        Message = "Pominięto (w użyciu)"
                    });
                }

                processed++;
                ReportCleanProgress(progress, item.RuleName, processed, total, report);
            }

            return report;
        }

        private static bool IsAnyParentReparsePoint(DirectoryInfo dir)
        {
            DirectoryInfo current = dir;
            while (current != null)
            {
                if (current.Exists && (current.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }

                current = current.Parent;
            }

            return false;
        }

        private static void ReportCleanProgress(
            IProgress<JunkScanProgress> progress,
            string currentName,
            int processed,
            int total,
            JunkCleanReport report)
        {
            if (progress == null)
            {
                return;
            }

            progress.Report(new JunkScanProgress
            {
                CurrentRuleName = currentName,
                ProcessedRules = processed,
                TotalRules = total,
                FindingsCount = report.DeletedCount,
                TotalBytes = report.DeletedBytes
            });
        }
    }
}
