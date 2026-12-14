using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using CClight.Core;
using Microsoft.Win32;

namespace CClight.Registry
{
    /// <summary>
    /// Deletes selected registry findings ONLY after creating and verifying a UTF-16 LE .reg backup.
    /// </summary>
    public sealed class RegistryCleaner
    {
        private readonly RegistryBackupService _backupService;
        private readonly ExclusionsService _exclusions;

        public RegistryCleaner(RegistryBackupService backupService = null, ExclusionsService exclusions = null)
        {
            _backupService = backupService ?? new RegistryBackupService();
            _exclusions = exclusions ?? new ExclusionsService();
        }

        public Task<RegistryCleanReport> CleanAsync(
            IEnumerable<RegistryFinding> findings,
            CancellationToken ct,
            IProgress<RegistryScanProgress> progress = null)
        {
            return Task.Run(() => CleanInternal(findings, ct, progress), ct);
        }

        private RegistryCleanReport CleanInternal(
            IEnumerable<RegistryFinding> findings,
            CancellationToken ct,
            IProgress<RegistryScanProgress> progress)
        {
            var report = new RegistryCleanReport();
            var candidates = (findings ?? Enumerable.Empty<RegistryFinding>())
                .Where(f => f != null && f.IsSelected)
                .Where(f => FeatureFlags.IsTierAllowed(f.Tier))
                .Where(f => !SafetyWhitelist.IsProtected(f.FullRegPath, f.ValueName, f.ValueData))
                .Where(f => !_exclusions.IsExcluded(f.FullRegPath, f.ValueName, f.ValueData))
                .ToList();

            if (candidates.Count == 0)
            {
                return report;
            }

            // Mandatory backup gate before any mutation.
            string backupPath = _backupService.CreateBackup(candidates);
            var backupInfo = new FileInfo(backupPath);
            if (!backupInfo.Exists || backupInfo.Length <= 0)
            {
                throw new IOException("Backup rejestru jest pusty — przerwano usuwanie.");
            }

            report.BackupFilePath = backupPath;
            report.BackupSizeBytes = backupInfo.Length;

            int total = candidates.Count;
            int processed = 0;

            foreach (var item in candidates)
            {
                ct.ThrowIfCancellationRequested();

                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(item.Hive, item.View))
                    {
                        if (item.DeleteWholeKey)
                        {
                            int lastSlash = item.SubKeyPath.LastIndexOf('\\');
                            if (lastSlash > 0)
                            {
                                string parentPath = item.SubKeyPath.Substring(0, lastSlash);
                                string childName = item.SubKeyPath.Substring(lastSlash + 1);
                                using (var parentKey = baseKey.OpenSubKey(parentPath, writable: true))
                                {
                                    if (parentKey != null)
                                    {
                                        parentKey.DeleteSubKeyTree(childName, throwOnMissingSubKey: false);
                                        report.DeletedCount++;
                                    }
                                    else
                                    {
                                        report.SkippedCount++;
                                    }
                                }
                            }
                            else
                            {
                                baseKey.DeleteSubKeyTree(item.SubKeyPath, throwOnMissingSubKey: false);
                                report.DeletedCount++;
                            }
                        }
                        else if (!string.IsNullOrEmpty(item.ValueName))
                        {
                            using (var key = baseKey.OpenSubKey(item.SubKeyPath, writable: true))
                            {
                                if (key != null)
                                {
                                    key.DeleteValue(item.ValueName, throwOnMissingValue: false);
                                    report.DeletedCount++;
                                }
                                else
                                {
                                    report.SkippedCount++;
                                }
                            }
                        }
                        else
                        {
                            report.SkippedCount++;
                        }
                    }
                }
                catch (Exception ex)
                {
                    report.SkippedCount++;
                    report.Errors.Add(string.Format("{0}: {1}", item.FullRegPath, ex.Message));
                }

                processed++;
                if (progress != null)
                {
                    progress.Report(new RegistryScanProgress
                    {
                        CurrentCategoryName = item.CategoryName,
                        ProcessedCategories = processed,
                        TotalCategories = total,
                        FindingsCount = report.DeletedCount
                    });
                }
            }

            return report;
        }
    }
}
