using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading;
using CClight.Core;
using Microsoft.Win32;

namespace CClight.Registry
{
    /// <summary>
    /// Active, conservative Basic-tier registry rules with explicit WOW64 (64/32-bit) dual-view scanning.
    /// </summary>
    public sealed class BasicRegistryRules : IRegistryRuleProvider
    {
        public const string CatMissingSharedDlls = "MissingSharedDlls";
        public const string CatInvalidAppPaths = "InvalidAppPaths";
        public const string CatOrphanedUninstallEntries = "OrphanedUninstallEntries";
        public const string CatBrokenStartupItems = "BrokenStartupItems";
        public const string CatInvalidMuiCache = "InvalidMuiCache";
        public const string CatUnusedFileExtensions = "UnusedFileExtensions";

        private static readonly Regex KbUpdateRegex = new Regex(@"\bKB\d{5,8}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly HashSet<string> ProtectedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".sys", ".bat", ".cmd", ".com", ".msi", ".msp", ".lnk",
            ".ini", ".inf", ".reg", ".txt", ".log", ".tmp", ".scr", ".cpl", ".msc",
            ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
            ".ico", ".cur", ".ani", ".ttf", ".otf", ".fon", ".ttc", ".ocx", ".ax",
            ".cab", ".zip", ".7z", ".rar", ".xml", ".json", ".html", ".htm", ".url",
            ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".svg", ".webp", ".mp3", ".mp4",
            ".wav", ".avi", ".mkv", ".pdf", ".doc", ".docx", ".xls", ".xlsx"
        };

        private readonly IReadOnlyList<RegistryCategoryInfo> _categories = new List<RegistryCategoryInfo>
        {
            new RegistryCategoryInfo
            {
                Id = CatMissingSharedDlls,
                Name = "Brakujące SharedDLLs",
                Description = "Wpisy w SharedDLLs wskazujące na nieistniejące pliki lokalne.",
                Tier = CleaningTier.Basic,
                IsEnabledByDefault = true
            },
            new RegistryCategoryInfo
            {
                Id = CatInvalidAppPaths,
                Name = "Nieprawidłowe App Paths",
                Description = "Wpisy w App Paths wskazujące brakujące pliki wykonywalne.",
                Tier = CleaningTier.Basic,
                IsEnabledByDefault = true
            },
            new RegistryCategoryInfo
            {
                Id = CatOrphanedUninstallEntries,
                Name = "Osierocone wpisy Uninstall",
                Description = "Wpisy deinstalacji bez istniejącego instalatora ani katalogu (z pominięciem MSI i aktualizacji Windows).",
                Tier = CleaningTier.Basic,
                IsEnabledByDefault = true
            },
            new RegistryCategoryInfo
            {
                Id = CatBrokenStartupItems,
                Name = "Uszkodzone wpisy Autostartu",
                Description = "Wpisy Run / RunOnce wskazujące na nieistniejące pliki lokalne.",
                Tier = CleaningTier.Basic,
                IsEnabledByDefault = true
            },
            new RegistryCategoryInfo
            {
                Id = CatInvalidMuiCache,
                Name = "Nieaktualny MuiCache",
                Description = "Wpisy MuiCache powiązane z usuniętymi plikami .exe.",
                Tier = CleaningTier.Basic,
                IsEnabledByDefault = true
            },
            new RegistryCategoryInfo
            {
                Id = CatUnusedFileExtensions,
                Name = "Nieużywane rozszerzenia plików",
                Description = "Rozszerzenia wskazujące na nieistniejący ProgID (z pominięciem rozszerzeń systemowych).",
                Tier = CleaningTier.Basic,
                IsEnabledByDefault = true
            }
        };

        public CleaningTier Tier
        {
            get { return CleaningTier.Basic; }
        }

        public IReadOnlyList<RegistryCategoryInfo> Categories
        {
            get { return _categories; }
        }

        public IEnumerable<RegistryFinding> ScanCategory(string categoryId, PathValidator validator, CancellationToken ct)
        {
            switch (categoryId)
            {
                case CatMissingSharedDlls:
                    return ScanMissingSharedDlls(validator, ct);
                case CatInvalidAppPaths:
                    return ScanInvalidAppPaths(validator, ct);
                case CatOrphanedUninstallEntries:
                    return ScanOrphanedUninstallEntries(validator, ct);
                case CatBrokenStartupItems:
                    return ScanBrokenStartupItems(validator, ct);
                case CatInvalidMuiCache:
                    return ScanInvalidMuiCache(validator, ct);
                case CatUnusedFileExtensions:
                    return ScanUnusedFileExtensions(ct);
                default:
                    return new List<RegistryFinding>();
            }
        }

        private static IEnumerable<RegistryView> GetRegistryViews()
        {
            if (Environment.Is64BitOperatingSystem)
            {
                yield return RegistryView.Registry64;
            }

            yield return RegistryView.Registry32;
        }

        private static IEnumerable<RegistryFinding> ScanMissingSharedDlls(PathValidator validator, CancellationToken ct)
        {
            var results = new List<RegistryFinding>();
            const string subKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs";

            foreach (var view in GetRegistryViews())
            {
                ct.ThrowIfCancellationRequested();
                bool isWow64 = view == RegistryView.Registry32 && Environment.Is64BitOperatingSystem;
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                using (var key = OpenSubKeySafe(baseKey, subKeyPath))
                {
                    if (key == null) continue;

                    foreach (string valueName in key.GetValueNames())
                    {
                        ct.ThrowIfCancellationRequested();
                        if (string.IsNullOrWhiteSpace(valueName)) continue;

                        var check = validator.ValidatePath(valueName, allowDirectory: false, checkWow64Redirect: isWow64);
                        if (check.Status == PathValidationStatus.Missing)
                        {
                            results.Add(new RegistryFinding
                            {
                                CategoryId = CatMissingSharedDlls,
                                CategoryName = "Brakujące SharedDLLs",
                                Tier = CleaningTier.Basic,
                                Hive = RegistryHive.LocalMachine,
                                View = view,
                                SubKeyPath = subKeyPath,
                                ValueName = valueName,
                                ValueData = Convert.ToString(key.GetValue(valueName)),
                                DeleteWholeKey = false,
                                Reason = "Brak pliku współdzielonej biblioteki DLL"
                            });
                        }
                    }
                }
            }

            return results;
        }

        private static IEnumerable<RegistryFinding> ScanInvalidAppPaths(PathValidator validator, CancellationToken ct)
        {
            var results = new List<RegistryFinding>();
            const string appPathsSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

            var targets = new List<Tuple<RegistryHive, RegistryView>>();
            foreach (var view in GetRegistryViews())
            {
                targets.Add(Tuple.Create(RegistryHive.LocalMachine, view));
            }
            targets.Add(Tuple.Create(RegistryHive.CurrentUser, Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32));

            foreach (var target in targets)
            {
                ct.ThrowIfCancellationRequested();
                bool isWow64 = target.Item1 == RegistryHive.LocalMachine &&
                               target.Item2 == RegistryView.Registry32 &&
                               Environment.Is64BitOperatingSystem;
                using (var baseKey = RegistryKey.OpenBaseKey(target.Item1, target.Item2))
                using (var root = OpenSubKeySafe(baseKey, appPathsSubKey))
                {
                    if (root == null) continue;

                    foreach (string appName in root.GetSubKeyNames())
                    {
                        ct.ThrowIfCancellationRequested();
                        string fullSubKey = appPathsSubKey + "\\" + appName;
                        if (SafetyWhitelist.IsProtectedKeyPath(fullSubKey)) continue;

                        using (var appKey = OpenSubKeySafe(root, appName))
                        {
                            if (appKey == null) continue;
                            string defaultVal = appKey.GetValue(string.Empty) as string;
                            if (string.IsNullOrWhiteSpace(defaultVal)) continue;

                            var check = validator.ValidatePath(defaultVal, allowDirectory: false, checkWow64Redirect: isWow64);
                            if (check.Status == PathValidationStatus.Missing)
                            {
                                results.Add(new RegistryFinding
                                {
                                    CategoryId = CatInvalidAppPaths,
                                    CategoryName = "Nieprawidłowe App Paths",
                                    Tier = CleaningTier.Basic,
                                    Hive = target.Item1,
                                    View = target.Item2,
                                    SubKeyPath = fullSubKey,
                                    ValueName = null,
                                    ValueData = defaultVal,
                                    DeleteWholeKey = true,
                                    Reason = "Brak pliku wykonywalnego wskazanego przez App Paths"
                                });
                            }
                        }
                    }
                }
            }

            return results;
        }

        private static IEnumerable<RegistryFinding> ScanOrphanedUninstallEntries(PathValidator validator, CancellationToken ct)
        {
            var results = new List<RegistryFinding>();
            const string uninstallSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

            var targets = new List<Tuple<RegistryHive, RegistryView>>();
            foreach (var view in GetRegistryViews())
            {
                targets.Add(Tuple.Create(RegistryHive.LocalMachine, view));
            }
            targets.Add(Tuple.Create(RegistryHive.CurrentUser, Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32));

            foreach (var target in targets)
            {
                ct.ThrowIfCancellationRequested();
                bool isWow64 = target.Item1 == RegistryHive.LocalMachine &&
                               target.Item2 == RegistryView.Registry32 &&
                               Environment.Is64BitOperatingSystem;
                using (var baseKey = RegistryKey.OpenBaseKey(target.Item1, target.Item2))
                using (var root = OpenSubKeySafe(baseKey, uninstallSubKey))
                {
                    if (root == null) continue;

                    foreach (string entryName in root.GetSubKeyNames())
                    {
                        ct.ThrowIfCancellationRequested();
                        string fullSubKey = uninstallSubKey + "\\" + entryName;
                        if (SafetyWhitelist.IsProtectedKeyPath(fullSubKey)) continue;

                        using (var entryKey = OpenSubKeySafe(root, entryName))
                        {
                            if (entryKey == null) continue;

                            object sysCompObj = entryKey.GetValue("SystemComponent");
                            if (sysCompObj is int && (int)sysCompObj == 1) continue;

                            string parentKey = entryKey.GetValue("ParentKeyName") as string;
                            if (!string.IsNullOrWhiteSpace(parentKey)) continue;

                            string displayName = entryKey.GetValue("DisplayName") as string;
                            string releaseType = entryKey.GetValue("ReleaseType") as string;
                            if (IsWindowsUpdateEntry(entryName, displayName, releaseType)) continue;

                            string uninstallStr = (entryKey.GetValue("UninstallString") as string)
                                                  ?? (entryKey.GetValue("QuietUninstallString") as string);
                            if (!string.IsNullOrWhiteSpace(uninstallStr) &&
                                uninstallStr.IndexOf("MsiExec", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                // Never touch MSI-managed uninstall entries.
                                continue;
                            }

                            string installLocation = entryKey.GetValue("InstallLocation") as string;

                            bool uninstallMissingOrEmpty = false;
                            if (string.IsNullOrWhiteSpace(uninstallStr))
                            {
                                uninstallMissingOrEmpty = true;
                            }
                            else
                            {
                                var uninstCheck = validator.ValidatePath(uninstallStr, allowDirectory: false, checkWow64Redirect: isWow64);
                                if (uninstCheck.Status != PathValidationStatus.Missing)
                                {
                                    // Either exists or skipped (e.g., complex/UNC/unmounted); do not flag.
                                    continue;
                                }
                                uninstallMissingOrEmpty = true;
                            }

                            bool installLocationMissingOrEmpty = false;
                            if (string.IsNullOrWhiteSpace(installLocation))
                            {
                                installLocationMissingOrEmpty = true;
                            }
                            else
                            {
                                var locCheck = validator.ValidatePath(installLocation, allowDirectory: true, checkWow64Redirect: isWow64);
                                if (locCheck.Status != PathValidationStatus.Missing)
                                {
                                    continue;
                                }
                                installLocationMissingOrEmpty = true;
                            }

                            // Only flag when BOTH UninstallString and InstallLocation are missing/invalid.
                            if (uninstallMissingOrEmpty && installLocationMissingOrEmpty &&
                                (!string.IsNullOrWhiteSpace(uninstallStr) || !string.IsNullOrWhiteSpace(installLocation)))
                            {
                                results.Add(new RegistryFinding
                                {
                                    CategoryId = CatOrphanedUninstallEntries,
                                    CategoryName = "Osierocone wpisy Uninstall",
                                    Tier = CleaningTier.Basic,
                                    Hive = target.Item1,
                                    View = target.Item2,
                                    SubKeyPath = fullSubKey,
                                    ValueName = null,
                                    ValueData = string.IsNullOrWhiteSpace(displayName) ? entryName : displayName,
                                    DeleteWholeKey = true,
                                    Reason = "Brak zarówno UninstallString, jak i katalogu InstallLocation"
                                });
                            }
                        }
                    }
                }
            }

            return results;
        }

        private static bool IsWindowsUpdateEntry(string entryName, string displayName, string releaseType)
        {
            if (!string.IsNullOrWhiteSpace(releaseType))
            {
                if (releaseType.IndexOf("Update", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    releaseType.IndexOf("Hotfix", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return true;
                }
            }

            if (!string.IsNullOrWhiteSpace(entryName) && KbUpdateRegex.IsMatch(entryName))
            {
                return true;
            }

            if (!string.IsNullOrWhiteSpace(displayName))
            {
                if (KbUpdateRegex.IsMatch(displayName) ||
                    displayName.IndexOf("Update for Windows", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    displayName.IndexOf("Security Update", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return true;
                }
            }

            return false;
        }

        private static IEnumerable<RegistryFinding> ScanBrokenStartupItems(PathValidator validator, CancellationToken ct)
        {
            var results = new List<RegistryFinding>();
            string[] runSubKeys =
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
            };

            var targets = new List<Tuple<RegistryHive, RegistryView>>();
            foreach (var view in GetRegistryViews())
            {
                targets.Add(Tuple.Create(RegistryHive.LocalMachine, view));
            }
            targets.Add(Tuple.Create(RegistryHive.CurrentUser, Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32));

            foreach (var target in targets)
            {
                bool isWow64 = target.Item1 == RegistryHive.LocalMachine &&
                               target.Item2 == RegistryView.Registry32 &&
                               Environment.Is64BitOperatingSystem;
                using (var baseKey = RegistryKey.OpenBaseKey(target.Item1, target.Item2))
                {
                    foreach (string runSubKey in runSubKeys)
                    {
                        ct.ThrowIfCancellationRequested();
                        using (var key = OpenSubKeySafe(baseKey, runSubKey))
                        {
                            if (key == null) continue;

                            foreach (string valueName in key.GetValueNames())
                            {
                                ct.ThrowIfCancellationRequested();
                                if (string.IsNullOrEmpty(valueName)) continue;

                                string cmd = key.GetValue(valueName) as string;
                                if (string.IsNullOrWhiteSpace(cmd)) continue;

                                var check = validator.ValidatePath(cmd, allowDirectory: false, checkWow64Redirect: isWow64);
                                if (check.Status == PathValidationStatus.Missing)
                                {
                                    results.Add(new RegistryFinding
                                    {
                                        CategoryId = CatBrokenStartupItems,
                                        CategoryName = "Uszkodzone wpisy Autostartu",
                                        Tier = CleaningTier.Basic,
                                        Hive = target.Item1,
                                        View = target.Item2,
                                        SubKeyPath = runSubKey,
                                        ValueName = valueName,
                                        ValueData = cmd,
                                        DeleteWholeKey = false,
                                        Reason = "Program autostartu nie istnieje na lokalnym woluminie"
                                    });
                                }
                            }
                        }
                    }
                }
            }

            return results;
        }

        private static IEnumerable<RegistryFinding> ScanInvalidMuiCache(PathValidator validator, CancellationToken ct)
        {
            var results = new List<RegistryFinding>();
            const string muiSubKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
            var view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32;

            using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
            using (var key = OpenSubKeySafe(baseKey, muiSubKey))
            {
                if (key == null) return results;

                foreach (string valueName in key.GetValueNames())
                {
                    ct.ThrowIfCancellationRequested();
                    if (string.IsNullOrWhiteSpace(valueName)) continue;
                    if (valueName.StartsWith("@", StringComparison.Ordinal)) continue;
                    if (string.Equals(valueName, "LangID", StringComparison.OrdinalIgnoreCase)) continue;

                    string exeCandidate = ExtractMuiExePath(valueName);
                    if (string.IsNullOrEmpty(exeCandidate)) continue;

                    string valueData = Convert.ToString(key.GetValue(valueName));
                    if (SafetyWhitelist.ContainsSecurityVendor(valueName, valueData)) continue;

                    var check = validator.ValidatePath(exeCandidate, allowDirectory: false);
                    if (check.Status == PathValidationStatus.Missing)
                    {
                        results.Add(new RegistryFinding
                        {
                            CategoryId = CatInvalidMuiCache,
                            CategoryName = "Nieaktualny MuiCache",
                            Tier = CleaningTier.Basic,
                            Hive = RegistryHive.CurrentUser,
                            View = view,
                            SubKeyPath = muiSubKey,
                            ValueName = valueName,
                            ValueData = valueData,
                            DeleteWholeKey = false,
                            Reason = "Plik .exe w pamięci MuiCache już nie istnieje"
                        });
                    }
                }
            }

            return results;
        }

        private static string ExtractMuiExePath(string valueName)
        {
            if (valueName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return valueName;
            }

            const string friendlySuffix = ".exe.FriendlyAppName";
            if (valueName.EndsWith(friendlySuffix, StringComparison.OrdinalIgnoreCase))
            {
                return valueName.Substring(0, valueName.Length - ".FriendlyAppName".Length);
            }

            const string companySuffix = ".exe.ApplicationCompany";
            if (valueName.EndsWith(companySuffix, StringComparison.OrdinalIgnoreCase))
            {
                return valueName.Substring(0, valueName.Length - ".ApplicationCompany".Length);
            }

            return null;
        }

        private static IEnumerable<RegistryFinding> ScanUnusedFileExtensions(CancellationToken ct)
        {
            var results = new List<RegistryFinding>();
            const string classesSubKey = @"SOFTWARE\Classes";
            var view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32;

            using (var hklmBase = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
            using (var hklmClasses = OpenSubKeySafe(hklmBase, classesSubKey))
            using (var hkcuBase = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
            using (var hkcuClasses = OpenSubKeySafe(hkcuBase, @"Software\Classes"))
            using (var hkcrBase = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, view))
            {
                if (hklmClasses == null) return results;

                Func<string, bool> existsInHklm = p => SubKeyExists(hklmClasses, p);
                Func<string, bool> existsInHkcu = p => hkcuClasses != null && SubKeyExists(hkcuClasses, p);
                Func<string, bool> existsInHkcr = p => SubKeyExists(hkcrBase, p);

                foreach (string subName in hklmClasses.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    if (!subName.StartsWith(".", StringComparison.Ordinal) || subName.Length < 2) continue;

                    using (var extKey = OpenSubKeySafe(hklmClasses, subName))
                    {
                        if (extKey == null) continue;

                        string progId = extKey.GetValue(string.Empty) as string;
                        string contentType = extKey.GetValue("Content Type") as string;
                        string perceivedType = extKey.GetValue("PerceivedType") as string;
                        string[] childNames = extKey.GetSubKeyNames();

                        if (IsUnusedFileExtension(
                            subName,
                            progId,
                            contentType,
                            perceivedType,
                            childNames,
                            existsInHklm,
                            existsInHkcu,
                            existsInHkcr))
                        {
                            results.Add(new RegistryFinding
                            {
                                CategoryId = CatUnusedFileExtensions,
                                CategoryName = "Nieużywane rozszerzenia plików",
                                Tier = CleaningTier.Basic,
                                Hive = RegistryHive.LocalMachine,
                                View = view,
                                SubKeyPath = classesSubKey + "\\" + subName,
                                ValueName = null,
                                ValueData = progId,
                                DeleteWholeKey = true,
                                Reason = string.Format("Rozszerzenie wskazuje nieistniejący ProgID: {0}", progId)
                            });
                        }
                    }
                }
            }

            return results;
        }

        public static bool IsUnusedFileExtension(
            string extensionName,
            string progId,
            string contentType,
            string perceivedType,
            IEnumerable<string> subKeyNames,
            Func<string, bool> progIdExistsInHklm,
            Func<string, bool> progIdExistsInHkcu,
            Func<string, bool> progIdExistsInHkcr)
        {
            if (string.IsNullOrWhiteSpace(extensionName) || !extensionName.StartsWith(".", StringComparison.Ordinal) || extensionName.Length < 2)
            {
                return false;
            }

            if (ProtectedExtensions.Contains(extensionName))
            {
                return false;
            }

            if (string.IsNullOrWhiteSpace(progId))
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(contentType) || !string.IsNullOrWhiteSpace(perceivedType))
            {
                return false;
            }

            if (subKeyNames != null)
            {
                foreach (string child in subKeyNames)
                {
                    if (!string.IsNullOrWhiteSpace(child))
                    {
                        return false;
                    }
                }
            }

            if (progIdExistsInHklm != null && progIdExistsInHklm(progId))
            {
                return false;
            }

            if (progIdExistsInHkcu != null && progIdExistsInHkcu(progId))
            {
                return false;
            }

            if (progIdExistsInHkcr != null && progIdExistsInHkcr(progId))
            {
                return false;
            }

            return true;
        }

        private static bool SubKeyExists(RegistryKey parent, string subKeyName)
        {
            if (parent == null || string.IsNullOrWhiteSpace(subKeyName))
            {
                return false;
            }

            using (var sub = OpenSubKeySafe(parent, subKeyName))
            {
                return sub != null;
            }
        }

        private static RegistryKey OpenSubKeySafe(RegistryKey parent, string subKeyName)
        {
            try
            {
                return parent.OpenSubKey(subKeyName, writable: false);
            }
            catch
            {
                return null;
            }
        }
    }
}
