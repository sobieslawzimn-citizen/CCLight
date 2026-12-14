using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using CClight.Core;

namespace CClight.Junk
{
    /// <summary>
    /// Asynchronous dry-run scanner for junk files with ReparsePoint and freshness protection.
    /// </summary>
    public sealed class JunkScanner
    {
        public Task<JunkScanResult> ScanAsync(
            IEnumerable<JunkRule> rules,
            CancellationToken ct,
            IProgress<JunkScanProgress> progress = null,
            Func<string, bool> isProcessRunning = null,
            DateTime? utcNowOverride = null)
        {
            return Task.Run(() => ScanInternal(rules, ct, progress, isProcessRunning, utcNowOverride), ct);
        }

        private static JunkScanResult ScanInternal(
            IEnumerable<JunkRule> rules,
            CancellationToken ct,
            IProgress<JunkScanProgress> progress,
            Func<string, bool> isProcessRunning,
            DateTime? utcNowOverride)
        {
            var result = new JunkScanResult();
            if (rules == null)
            {
                return result;
            }

            var ruleList = rules.ToList();
            var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var processCheck = isProcessRunning ?? DefaultProcessRunningCheck;
            DateTime nowUtc = utcNowOverride ?? DateTime.UtcNow;

            int totalRules = ruleList.Count;
            int processedRules = 0;

            foreach (var rule in ruleList)
            {
                ct.ThrowIfCancellationRequested();

                if (rule == null)
                {
                    processedRules++;
                    continue;
                }

                // Defense-in-depth: block disallowed tiers directly in the scanner engine.
                if (!FeatureFlags.IsTierAllowed(rule.ParsedTier))
                {
                    result.Skipped.Add(new JunkSkipEntry
                    {
                        RuleId = rule.Id,
                        Path = rule.Name ?? rule.Id,
                        Reason = JunkSkipReason.BlockedTier,
                        Message = "Pominięto (zablokowany poziom Intermediate)"
                    });
                    processedRules++;
                    ReportProgress(progress, rule.Name, processedRules, totalRules, result);
                    continue;
                }

                if (rule.ProcessNames != null && rule.ProcessNames.Count > 0)
                {
                    string runningProc = rule.ProcessNames.FirstOrDefault(p => !string.IsNullOrWhiteSpace(p) && processCheck(p));
                    if (!string.IsNullOrEmpty(runningProc))
                    {
                        result.Skipped.Add(new JunkSkipEntry
                        {
                            RuleId = rule.Id,
                            Path = runningProc,
                            Reason = JunkSkipReason.BrowserRunning,
                            Message = string.Format("Pominięto (uruchomiony proces: {0})", runningProc)
                        });
                        processedRules++;
                        ReportProgress(progress, rule.Name, processedRules, totalRules, result);
                        continue;
                    }
                }

                if (rule.IsRecycleBin)
                {
                    long rbSize;
                    long rbCount;
                    if (RecycleBinHelper.TryQueryRecycleBin(out rbSize, out rbCount) && (rbSize > 0 || rbCount > 0))
                    {
                        var finding = new JunkFinding
                        {
                            RuleId = rule.Id,
                            Category = rule.Category,
                            RuleName = rule.Name,
                            FullPath = "Kosz systemowy (Recycle Bin)",
                            SizeBytes = rbSize,
                            LastWriteUtc = nowUtc,
                            IsRecycleBin = true,
                            RecycleBinItemCount = rbCount,
                            IsSelected = true
                        };
                        result.Findings.Add(finding);
                        AccumulateSummary(result.RuleSummaries, rule.Id, rbCount > 0 ? (int)Math.Min(int.MaxValue, rbCount) : 1, rbSize);
                    }

                    processedRules++;
                    ReportProgress(progress, rule.Name, processedRules, totalRules, result);
                    continue;
                }

                var includeRegexes = CompileGlobs(rule.IncludePatterns);
                var excludeRegexes = CompileGlobs(rule.ExcludePatterns);

                foreach (string rawPath in rule.Paths)
                {
                    ct.ThrowIfCancellationRequested();
                    foreach (string resolvedRoot in ExpandWildcardDirectories(rawPath))
                    {
                        ct.ThrowIfCancellationRequested();
                        ScanDirectoryRecursive(
                            resolvedRoot,
                            rule,
                            includeRegexes,
                            excludeRegexes,
                            nowUtc,
                            seenFiles,
                            result,
                            ct);
                    }
                }

                processedRules++;
                ReportProgress(progress, rule.Name, processedRules, totalRules, result);
            }

            return result;
        }

        private static void ScanDirectoryRecursive(
            string dirPath,
            JunkRule rule,
            List<Regex> includeRegexes,
            List<Regex> excludeRegexes,
            DateTime nowUtc,
            HashSet<string> seenFiles,
            JunkScanResult result,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();

            DirectoryInfo dirInfo;
            try
            {
                dirInfo = new DirectoryInfo(dirPath);
                if (!dirInfo.Exists)
                {
                    return;
                }

                // Never traverse symlinks or directory junctions.
                if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    result.Skipped.Add(new JunkSkipEntry
                    {
                        RuleId = rule.Id,
                        Path = dirPath,
                        Reason = JunkSkipReason.ReparsePoint,
                        Message = "Pominięto (punkt połączenia / symlink)"
                    });
                    return;
                }
            }
            catch (IOException)
            {
                result.Skipped.Add(new JunkSkipEntry
                {
                    RuleId = rule.Id,
                    Path = dirPath,
                    Reason = JunkSkipReason.InUseOrLocked,
                    Message = "Pominięto (w użyciu)"
                });
                return;
            }
            catch (UnauthorizedAccessException)
            {
                result.Skipped.Add(new JunkSkipEntry
                {
                    RuleId = rule.Id,
                    Path = dirPath,
                    Reason = JunkSkipReason.InUseOrLocked,
                    Message = "Pominięto (w użyciu)"
                });
                return;
            }

            FileInfo[] files = null;
            try
            {
                files = dirInfo.GetFiles();
            }
            catch (IOException)
            {
                result.Skipped.Add(new JunkSkipEntry
                {
                    RuleId = rule.Id,
                    Path = dirPath,
                    Reason = JunkSkipReason.InUseOrLocked,
                    Message = "Pominięto (w użyciu)"
                });
            }
            catch (UnauthorizedAccessException)
            {
                result.Skipped.Add(new JunkSkipEntry
                {
                    RuleId = rule.Id,
                    Path = dirPath,
                    Reason = JunkSkipReason.InUseOrLocked,
                    Message = "Pominięto (w użyciu)"
                });
            }

            if (files != null)
            {
                foreach (var file in files)
                {
                    ct.ThrowIfCancellationRequested();

                    try
                    {
                        if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            result.Skipped.Add(new JunkSkipEntry
                            {
                                RuleId = rule.Id,
                                Path = file.FullName,
                                Reason = JunkSkipReason.ReparsePoint,
                                Message = "Pominięto (symlink)"
                            });
                            continue;
                        }

                        if (!MatchesPatterns(file.Name, includeRegexes, excludeRegexes))
                        {
                            continue;
                        }

                        DateTime newestTimestampUtc = file.LastWriteTimeUtc > file.CreationTimeUtc
                            ? file.LastWriteTimeUtc
                            : file.CreationTimeUtc;

                        if (rule.MinAgeHours > 0 && (nowUtc - newestTimestampUtc).TotalHours < rule.MinAgeHours)
                        {
                            result.Skipped.Add(new JunkSkipEntry
                            {
                                RuleId = rule.Id,
                                Path = file.FullName,
                                Reason = JunkSkipReason.TooFresh,
                                Message = string.Format("Pominięto (zbyt świeży < {0}h)", rule.MinAgeHours)
                            });
                            continue;
                        }

                        string normalizedFullPath = Path.GetFullPath(file.FullName);
                        if (!seenFiles.Add(normalizedFullPath))
                        {
                            continue;
                        }

                        long length = file.Length;
                        result.Findings.Add(new JunkFinding
                        {
                            RuleId = rule.Id,
                            Category = rule.Category,
                            RuleName = rule.Name,
                            FullPath = normalizedFullPath,
                            SizeBytes = length,
                            LastWriteUtc = file.LastWriteTimeUtc,
                            IsSelected = true
                        });
                        AccumulateSummary(result.RuleSummaries, rule.Id, 1, length);
                    }
                    catch (IOException)
                    {
                        result.Skipped.Add(new JunkSkipEntry
                        {
                            RuleId = rule.Id,
                            Path = file.FullName,
                            Reason = JunkSkipReason.InUseOrLocked,
                            Message = "Pominięto (w użyciu)"
                        });
                    }
                    catch (UnauthorizedAccessException)
                    {
                        result.Skipped.Add(new JunkSkipEntry
                        {
                            RuleId = rule.Id,
                            Path = file.FullName,
                            Reason = JunkSkipReason.InUseOrLocked,
                            Message = "Pominięto (w użyciu)"
                        });
                    }
                }
            }

            DirectoryInfo[] subDirs = null;
            try
            {
                subDirs = dirInfo.GetDirectories();
            }
            catch (IOException)
            {
                return;
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }

            if (subDirs != null)
            {
                foreach (var subDir in subDirs)
                {
                    ct.ThrowIfCancellationRequested();
                    ScanDirectoryRecursive(subDir.FullName, rule, includeRegexes, excludeRegexes, nowUtc, seenFiles, result, ct);
                }
            }
        }

        public static IEnumerable<string> ExpandWildcardDirectories(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                yield break;
            }

            string expanded = Environment.ExpandEnvironmentVariables(rawPath.Trim());
            if (expanded.IndexOf('%') >= 0)
            {
                // Unexpanded environment variable; skip safely.
                yield break;
            }

            if (expanded.IndexOf('*') < 0 && expanded.IndexOf('?') < 0)
            {
                yield return expanded;
                yield break;
            }

            string normalized = expanded.Replace('/', '\\');
            string[] segments = normalized.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length == 0)
            {
                yield break;
            }

            List<string> candidates = new List<string>();
            int startIndex = 0;

            if (segments[0].Length == 2 && segments[0][1] == ':')
            {
                candidates.Add(segments[0] + "\\");
                startIndex = 1;
            }
            else if (normalized.StartsWith("\\"))
            {
                candidates.Add("\\");
            }
            else
            {
                candidates.Add(string.Empty);
            }

            for (int i = startIndex; i < segments.Length; i++)
            {
                string segment = segments[i];
                var nextCandidates = new List<string>();
                bool hasWildcard = segment.IndexOf('*') >= 0 || segment.IndexOf('?') >= 0;

                foreach (string current in candidates)
                {
                    if (!hasWildcard)
                    {
                        string combined = string.IsNullOrEmpty(current) ? segment : Path.Combine(current, segment);
                        nextCandidates.Add(combined);
                    }
                    else
                    {
                        try
                        {
                            if (Directory.Exists(current))
                            {
                                var dirInfo = new DirectoryInfo(current);
                                if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                                {
                                    continue;
                                }

                                foreach (var sub in dirInfo.GetDirectories(segment))
                                {
                                    if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)
                                    {
                                        nextCandidates.Add(sub.FullName);
                                    }
                                }
                            }
                        }
                        catch
                        {
                            // Ignore inaccessible intermediate segments.
                        }
                    }
                }

                candidates = nextCandidates;
                if (candidates.Count == 0)
                {
                    yield break;
                }
            }

            foreach (string candidate in candidates)
            {
                yield return candidate;
            }
        }

        private static bool MatchesPatterns(string fileName, List<Regex> includeRegexes, List<Regex> excludeRegexes)
        {
            if (excludeRegexes != null)
            {
                foreach (var ex in excludeRegexes)
                {
                    if (ex.IsMatch(fileName))
                    {
                        return false;
                    }
                }
            }

            if (includeRegexes == null || includeRegexes.Count == 0)
            {
                return true;
            }

            foreach (var inc in includeRegexes)
            {
                if (inc.IsMatch(fileName))
                {
                    return true;
                }
            }

            return false;
        }

        private static List<Regex> CompileGlobs(IEnumerable<string> patterns)
        {
            var list = new List<Regex>();
            if (patterns == null)
            {
                return list;
            }

            foreach (string pattern in patterns)
            {
                if (string.IsNullOrWhiteSpace(pattern))
                {
                    continue;
                }

                string regexStr = "^" + Regex.Escape(pattern.Trim()).Replace("\\*", ".*").Replace("\\?", ".") + "$";
                list.Add(new Regex(regexStr, RegexOptions.IgnoreCase | RegexOptions.Compiled));
            }

            return list;
        }

        private static void AccumulateSummary(Dictionary<string, JunkRuleSummary> map, string ruleId, int count, long bytes)
        {
            if (string.IsNullOrEmpty(ruleId))
            {
                return;
            }

            JunkRuleSummary summary;
            if (!map.TryGetValue(ruleId, out summary))
            {
                summary = new JunkRuleSummary { RuleId = ruleId };
                map[ruleId] = summary;
            }

            summary.ItemCount += count;
            summary.TotalBytes += bytes;
        }

        private static void ReportProgress(
            IProgress<JunkScanProgress> progress,
            string ruleName,
            int processedRules,
            int totalRules,
            JunkScanResult result)
        {
            if (progress == null)
            {
                return;
            }

            progress.Report(new JunkScanProgress
            {
                CurrentRuleName = ruleName,
                ProcessedRules = processedRules,
                TotalRules = totalRules,
                FindingsCount = result.Findings.Count,
                TotalBytes = result.TotalBytes
            });
        }

        public static bool DefaultProcessRunningCheck(string processName)
        {
            try
            {
                return Process.GetProcessesByName(processName).Length > 0;
            }
            catch
            {
                return false;
            }
        }
    }
}
