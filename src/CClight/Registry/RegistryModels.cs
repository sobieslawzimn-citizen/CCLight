using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Threading;
using CClight.Core;
using Microsoft.Win32;

namespace CClight.Registry
{
    public sealed class RegistryCategoryInfo
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Description { get; set; }
        public CleaningTier Tier { get; set; }
        public bool IsEnabledByDefault { get; set; }
    }

    public interface IRegistryRuleProvider
    {
        CleaningTier Tier { get; }
        IReadOnlyList<RegistryCategoryInfo> Categories { get; }
        IEnumerable<RegistryFinding> ScanCategory(string categoryId, PathValidator validator, CancellationToken ct);
    }

    public sealed class RegistryFinding : INotifyPropertyChanged
    {
        private bool _isSelected = true;

        public string CategoryId { get; set; }
        public string CategoryName { get; set; }
        public CleaningTier Tier { get; set; }
        public RegistryHive Hive { get; set; }
        public RegistryView View { get; set; }
        public string SubKeyPath { get; set; }
        public string ValueName { get; set; }
        public string ValueData { get; set; }
        public bool DeleteWholeKey { get; set; }
        public string Reason { get; set; }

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

        public string DisplayValueName
        {
            get { return string.IsNullOrEmpty(ValueName) ? "(Klucz)" : ValueName; }
        }

        public string FullRegPath
        {
            get
            {
                string hiveName = HiveToRegName(Hive);
                string normalizedSubKey = NormalizeSubKeyForView(Hive, View, SubKeyPath);
                return string.IsNullOrEmpty(normalizedSubKey)
                    ? hiveName
                    : hiveName + "\\" + normalizedSubKey;
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public static string HiveToRegName(RegistryHive hive)
        {
            switch (hive)
            {
                case RegistryHive.LocalMachine: return "HKEY_LOCAL_MACHINE";
                case RegistryHive.CurrentUser: return "HKEY_CURRENT_USER";
                case RegistryHive.ClassesRoot: return "HKEY_CLASSES_ROOT";
                case RegistryHive.Users: return "HKEY_USERS";
                case RegistryHive.CurrentConfig: return "HKEY_CURRENT_CONFIG";
                default: return hive.ToString();
            }
        }

        public static string NormalizeSubKeyForView(RegistryHive hive, RegistryView view, string subKeyPath)
        {
            if (string.IsNullOrEmpty(subKeyPath))
            {
                return string.Empty;
            }

            if (hive == RegistryHive.LocalMachine &&
                view == RegistryView.Registry32 &&
                Environment.Is64BitOperatingSystem)
            {
                if (subKeyPath.Equals("SOFTWARE", StringComparison.OrdinalIgnoreCase))
                {
                    return "SOFTWARE\\WOW6432Node";
                }

                if (subKeyPath.StartsWith("SOFTWARE\\", StringComparison.OrdinalIgnoreCase) &&
                    !subKeyPath.StartsWith("SOFTWARE\\WOW6432Node\\", StringComparison.OrdinalIgnoreCase))
                {
                    return "SOFTWARE\\WOW6432Node\\" + subKeyPath.Substring("SOFTWARE\\".Length);
                }
            }

            return subKeyPath;
        }
    }

    public sealed class RegistryScanProgress
    {
        public string CurrentCategoryName { get; set; }
        public int ProcessedCategories { get; set; }
        public int TotalCategories { get; set; }
        public int FindingsCount { get; set; }
    }

    public sealed class RegistryScanResult
    {
        public List<RegistryFinding> Findings { get; set; } = new List<RegistryFinding>();
        public Dictionary<string, int> CategoryCounts { get; set; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public List<string> Warnings { get; set; } = new List<string>();
    }

    public sealed class RegistryCleanReport
    {
        public string BackupFilePath { get; set; }
        public long BackupSizeBytes { get; set; }
        public int DeletedCount { get; set; }
        public int SkippedCount { get; set; }
        public List<string> Errors { get; set; } = new List<string>();
    }

    public sealed class BackupFileInfo
    {
        public string FileName { get; set; }
        public string FullPath { get; set; }
        public DateTime CreatedLocal { get; set; }
        public long SizeBytes { get; set; }

        public string DisplaySize
        {
            get { return CClight.Junk.JunkFinding.FormatBytes(SizeBytes); }
        }

        public string DisplayDate
        {
            get { return CreatedLocal.ToString("yyyy-MM-dd HH:mm:ss"); }
        }
    }
}
