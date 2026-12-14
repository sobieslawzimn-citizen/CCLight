using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.Serialization;
using CClight.Core;

namespace CClight.Junk
{
    [DataContract]
    public sealed class JunkRuleSet
    {
        [DataMember(Name = "version")]
        public int Version { get; set; }

        [DataMember(Name = "rules")]
        public List<JunkRule> Rules { get; set; }
    }

    [DataContract]
    public sealed class JunkRule
    {
        [DataMember(Name = "id")]
        public string Id { get; set; }

        [DataMember(Name = "tier")]
        public string Tier { get; set; }

        [DataMember(Name = "category")]
        public string Category { get; set; }

        [DataMember(Name = "name")]
        public string Name { get; set; }

        [DataMember(Name = "paths")]
        public List<string> Paths { get; set; }

        [DataMember(Name = "includePatterns")]
        public List<string> IncludePatterns { get; set; }

        [DataMember(Name = "excludePatterns")]
        public List<string> ExcludePatterns { get; set; }

        [DataMember(Name = "minAgeHours")]
        public int MinAgeHours { get; set; }

        [DataMember(Name = "enabledByDefault")]
        public bool EnabledByDefault { get; set; }

        [DataMember(Name = "processNames")]
        public List<string> ProcessNames { get; set; }

        [DataMember(Name = "isRecycleBin")]
        public bool IsRecycleBin { get; set; }

        public CleaningTier ParsedTier
        {
            get
            {
                if (string.Equals(Tier, "basic", StringComparison.OrdinalIgnoreCase))
                {
                    return CleaningTier.Basic;
                }

                return CleaningTier.Intermediate;
            }
        }
    }

    public sealed class JunkFinding : INotifyPropertyChanged
    {
        private bool _isSelected = true;

        public string RuleId { get; set; }
        public string Category { get; set; }
        public string RuleName { get; set; }
        public string FullPath { get; set; }
        public long SizeBytes { get; set; }
        public DateTime LastWriteUtc { get; set; }
        public bool IsRecycleBin { get; set; }
        public long RecycleBinItemCount { get; set; }

        public bool IsSelected
        {
            get { return _isSelected; }
            set
            {
                if (_isSelected != value)
                {
                    _isSelected = value;
                    var handler = PropertyChanged;
                    if (handler != null)
                    {
                        handler(this, new PropertyChangedEventArgs("IsSelected"));
                    }
                }
            }
        }

        public string DisplaySize
        {
            get { return FormatBytes(SizeBytes); }
        }

        public string DisplayModified
        {
            get
            {
                if (IsRecycleBin)
                {
                    return string.Format("{0} elem.", RecycleBinItemCount);
                }

                return LastWriteUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public static string FormatBytes(long bytes)
        {
            if (bytes < 0) bytes = 0;
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            double value = bytes;
            int idx = 0;
            while (value >= 1024.0 && idx < units.Length - 1)
            {
                value /= 1024.0;
                idx++;
            }

            if (idx == 0)
            {
                return string.Format("{0} B", bytes);
            }

            return string.Format("{0:0.##} {1}", value, units[idx]);
        }
    }

    public enum JunkSkipReason
    {
        InUseOrLocked,
        TooFresh,
        ReparsePoint,
        BlockedTier,
        BrowserRunning,
        NotFound
    }

    public sealed class JunkSkipEntry
    {
        public string RuleId { get; set; }
        public string Path { get; set; }
        public JunkSkipReason Reason { get; set; }
        public string Message { get; set; }
    }

    public sealed class JunkScanProgress
    {
        public string CurrentRuleName { get; set; }
        public int ProcessedRules { get; set; }
        public int TotalRules { get; set; }
        public int FindingsCount { get; set; }
        public long TotalBytes { get; set; }
    }

    public sealed class JunkRuleSummary
    {
        public string RuleId { get; set; }
        public int ItemCount { get; set; }
        public long TotalBytes { get; set; }
    }

    public sealed class JunkScanResult
    {
        public List<JunkFinding> Findings { get; set; } = new List<JunkFinding>();
        public List<JunkSkipEntry> Skipped { get; set; } = new List<JunkSkipEntry>();
        public Dictionary<string, JunkRuleSummary> RuleSummaries { get; set; } = new Dictionary<string, JunkRuleSummary>(StringComparer.OrdinalIgnoreCase);

        public long TotalBytes
        {
            get
            {
                long total = 0;
                foreach (var item in Findings)
                {
                    total += item.SizeBytes;
                }
                return total;
            }
        }
    }

    public sealed class JunkCleanReport
    {
        public int DeletedCount { get; set; }
        public long DeletedBytes { get; set; }
        public List<JunkSkipEntry> Skipped { get; set; } = new List<JunkSkipEntry>();

        public int SkippedInUseCount { get; set; }
        public int SkippedTooFreshCount { get; set; }
        public int SkippedReparsePointCount { get; set; }
        public int SkippedBlockedTierCount { get; set; }
        public int SkippedOtherCount { get; set; }
    }
}
