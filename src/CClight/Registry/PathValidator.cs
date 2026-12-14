using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace CClight.Registry
{
    public interface IFileSystemProbe
    {
        bool FileExists(string path);
        bool DirectoryExists(string path);
        bool IsDriveMounted(string driveRoot);
    }

    public sealed class WindowsFileSystemProbe : IFileSystemProbe
    {
        private readonly HashSet<string> _mountedRoots;

        public WindowsFileSystemProbe()
        {
            _mountedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var drive in DriveInfo.GetDrives())
                {
                    if (drive.IsReady)
                    {
                        _mountedRoots.Add(drive.Name.TrimEnd('\\') + "\\");
                    }
                }
            }
            catch
            {
                // Fallback: assume C:\ if DriveInfo enumeration fails.
                _mountedRoots.Add("C:\\");
            }
        }

        public bool FileExists(string path)
        {
            return File.Exists(path);
        }

        public bool DirectoryExists(string path)
        {
            return Directory.Exists(path);
        }

        public bool IsDriveMounted(string driveRoot)
        {
            if (string.IsNullOrWhiteSpace(driveRoot))
            {
                return false;
            }

            string normalized = driveRoot.TrimEnd('\\') + "\\";
            return _mountedRoots.Contains(normalized);
        }
    }

    public enum PathValidationStatus
    {
        Exists,
        Missing,
        Skipped
    }

    public sealed class PathValidationResult
    {
        public PathValidationStatus Status { get; set; }
        public string NormalizedPath { get; set; }
        public string Reason { get; set; }
    }

    /// <summary>
    /// Safely parses registry command lines / file paths before checking filesystem existence.
    /// </summary>
    public sealed class PathValidator
    {
        private static readonly Regex ResourceIndexRegex = new Regex(@",-?\d+$", RegexOptions.Compiled);
        private static readonly Regex DriveRootRegex = new Regex(@"^[A-Za-z]:\\", RegexOptions.Compiled);
        private static readonly Regex ExecutableTokenRegex = new Regex(
            @"^(?<exe>.+?\.(?:exe|dll|cpl|msc|ocx|scr|sys|bat|cmd|com))(?:\s+.*)?$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private readonly IFileSystemProbe _probe;
        private readonly Func<string, string> _expandEnv;

        public PathValidator(IFileSystemProbe probe = null, Func<string, string> expandEnv = null)
        {
            _probe = probe ?? new WindowsFileSystemProbe();
            _expandEnv = expandEnv ?? Environment.ExpandEnvironmentVariables;
        }

        public PathValidationResult ValidatePath(string rawValue, bool allowDirectory = true, bool checkWow64Redirect = false)
        {
            if (string.IsNullOrWhiteSpace(rawValue))
            {
                return Skipped(null, "Pusta wartość");
            }

            string trimmed = rawValue.Trim();

            if (SafetyWhitelist.ContainsSecurityVendor(trimmed))
            {
                return Skipped(trimmed, "Chroniony wpis dostawcy zabezpieczeń");
            }

            if (IsNonLocalScheme(trimmed))
            {
                return Skipped(trimmed, "Pominięto schemat nielokalny / URI / UNC");
            }

            // Strip indirect resource prefix (@) and trailing resource ID (,-33057).
            if (trimmed.StartsWith("@", StringComparison.Ordinal))
            {
                trimmed = trimmed.Substring(1).TrimStart();
            }

            trimmed = ResourceIndexRegex.Replace(trimmed, string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(trimmed))
            {
                return Skipped(rawValue, "Brak ścieżki po usunięciu indeksu zasobu");
            }

            // Extract quoted or unquoted executable path from CLI arguments.
            string candidate = ExtractPathCandidate(trimmed);
            if (string.IsNullOrWhiteSpace(candidate))
            {
                return Skipped(trimmed, "Nie udało się wyodrębnić ścieżki");
            }

            if (IsNonLocalScheme(candidate))
            {
                return Skipped(candidate, "Pominięto ścieżkę UNC / URI");
            }

            string expanded = _expandEnv(candidate).Trim().Trim('"');
            if (expanded.IndexOf('%') >= 0)
            {
                return Skipped(expanded, "Nierozwinięta zmienna środowiskowa");
            }

            if (IsNonLocalScheme(expanded))
            {
                return Skipped(expanded, "Pominięto ścieżkę UNC / URI");
            }

            if (!DriveRootRegex.IsMatch(expanded))
            {
                // Relative command names (e.g., "notepad.exe") without drive root are skipped to prevent false positives.
                return Skipped(expanded, "Ścieżka względna lub bez litery dysku");
            }

            string root = expanded.Substring(0, 3);
            if (!_probe.IsDriveMounted(root))
            {
                return Skipped(expanded, "Napęd odłączony lub niedostępny");
            }

            if (SafetyWhitelist.ContainsSecurityVendor(expanded))
            {
                return Skipped(expanded, "Chroniony wpis dostawcy zabezpieczeń");
            }

            if (_probe.FileExists(expanded))
            {
                return new PathValidationResult
                {
                    Status = PathValidationStatus.Exists,
                    NormalizedPath = expanded,
                    Reason = "Plik istnieje"
                };
            }

            if (allowDirectory && _probe.DirectoryExists(expanded))
            {
                return new PathValidationResult
                {
                    Status = PathValidationStatus.Exists,
                    NormalizedPath = expanded,
                    Reason = "Katalog istnieje"
                };
            }

            if (checkWow64Redirect)
            {
                string sysRoot = _expandEnv("%SystemRoot%");
                if (!string.IsNullOrWhiteSpace(sysRoot) && sysRoot.IndexOf('%') < 0)
                {
                    string trimmedRoot = sysRoot.TrimEnd('\\');
                    string system32Prefix = trimmedRoot + "\\System32\\";
                    string sysWow64Prefix = trimmedRoot + "\\SysWOW64\\";

                    if (expanded.StartsWith(system32Prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        string wow64Path = sysWow64Prefix + expanded.Substring(system32Prefix.Length);
                        if (_probe.FileExists(wow64Path))
                        {
                            return new PathValidationResult
                            {
                                Status = PathValidationStatus.Exists,
                                NormalizedPath = wow64Path,
                                Reason = "Plik istnieje (przekierowanie WOW64 SysWOW64)"
                            };
                        }

                        if (allowDirectory && _probe.DirectoryExists(wow64Path))
                        {
                            return new PathValidationResult
                            {
                                Status = PathValidationStatus.Exists,
                                NormalizedPath = wow64Path,
                                Reason = "Katalog istnieje (przekierowanie WOW64 SysWOW64)"
                            };
                        }
                    }
                }
            }

            return new PathValidationResult
            {
                Status = PathValidationStatus.Missing,
                NormalizedPath = expanded,
                Reason = "Plik docelowy nie istnieje"
            };
        }

        private string ExtractPathCandidate(string value)
        {
            if (value.StartsWith("\"", StringComparison.Ordinal))
            {
                int closingQuote = value.IndexOf('"', 1);
                if (closingQuote > 1)
                {
                    return value.Substring(1, closingQuote - 1).Trim();
                }

                return value.Trim('"').Trim();
            }

            // If the full expanded string itself exists on disk (e.g., path with spaces, no args), keep it.
            string fullExpanded = _expandEnv(value).Trim();
            if (DriveRootRegex.IsMatch(fullExpanded) && (_probe.FileExists(fullExpanded) || _probe.DirectoryExists(fullExpanded)))
            {
                return value;
            }

            var match = ExecutableTokenRegex.Match(value);
            if (match.Success)
            {
                return match.Groups["exe"].Value.Trim();
            }

            // Fallback: if there are CLI switches starting with " /" or " -", trim from there.
            int slashSwitch = value.IndexOf(" /", StringComparison.Ordinal);
            int dashSwitch = value.IndexOf(" -", StringComparison.Ordinal);
            int cutIndex = -1;
            if (slashSwitch > 0 && dashSwitch > 0) cutIndex = Math.Min(slashSwitch, dashSwitch);
            else if (slashSwitch > 0) cutIndex = slashSwitch;
            else if (dashSwitch > 0) cutIndex = dashSwitch;

            if (cutIndex > 0)
            {
                return value.Substring(0, cutIndex).Trim();
            }

            return value;
        }

        private static bool IsNonLocalScheme(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return true;
            }

            string v = value.Trim().Trim('"');
            return v.StartsWith("\\\\", StringComparison.Ordinal) ||
                   v.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase) ||
                   v.StartsWith("shell:", StringComparison.OrdinalIgnoreCase) ||
                   v.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                   v.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                   v.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ||
                   v.StartsWith("file:", StringComparison.OrdinalIgnoreCase);
        }

        private static PathValidationResult Skipped(string normalized, string reason)
        {
            return new PathValidationResult
            {
                Status = PathValidationStatus.Skipped,
                NormalizedPath = normalized,
                Reason = reason
            };
        }
    }
}
