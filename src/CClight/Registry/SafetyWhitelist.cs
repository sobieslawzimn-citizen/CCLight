using System;

namespace CClight.Registry
{
    /// <summary>
    /// Hardcoded safety whitelist blocking critical Windows hives/keys and security vendor entries.
    /// </summary>
    public static class SafetyWhitelist
    {
        private static readonly string[] ProtectedKeySegments =
        {
            "SAM",
            "SECURITY",
            "BCD",
            "BCD00000000",
            "HARDWARE",
            "Session Manager",
            "Policies"
        };

        private static readonly string[] SecurityVendorKeywords =
        {
            "Bitdefender",
            "Windows Defender",
            "WinDefend",
            "MsMpEng",
            "Kaspersky",
            "ESET",
            "Malwarebytes",
            "CrowdStrike",
            "SentinelOne",
            "Sophos",
            "Norton",
            "Symantec",
            "Avast",
            "AVG",
            "McAfee",
            "Trend Micro"
        };

        public static bool IsProtectedKeyPath(string keyPath)
        {
            if (string.IsNullOrWhiteSpace(keyPath))
            {
                return true;
            }

            string normalized = keyPath.Replace('/', '\\');
            string[] segments = normalized.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);

            foreach (string segment in segments)
            {
                foreach (string protectedSeg in ProtectedKeySegments)
                {
                    if (string.Equals(segment, protectedSeg, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            return ContainsSecurityVendor(normalized);
        }

        public static bool ContainsSecurityVendor(params string[] values)
        {
            if (values == null)
            {
                return false;
            }

            foreach (string value in values)
            {
                if (string.IsNullOrWhiteSpace(value))
                {
                    continue;
                }

                foreach (string vendor in SecurityVendorKeywords)
                {
                    if (value.IndexOf(vendor, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        public static bool IsProtected(string keyPath, string valueName, string valueData)
        {
            return IsProtectedKeyPath(keyPath) || ContainsSecurityVendor(valueName, valueData);
        }
    }
}
