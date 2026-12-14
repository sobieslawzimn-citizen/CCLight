using System;
using System.Collections.Generic;
using System.Threading;
using CClight.Core;

namespace CClight.Registry
{
    /// <summary>
    /// Architectural extension gate for future Intermediate registry rules.
    /// Hard-blocked at runtime whenever <see cref="FeatureFlags.EnableIntermediateTier"/> is false.
    /// </summary>
    public sealed class IntermediateRegistryRules : IRegistryRuleProvider
    {
        public const string CatOrphanedTypeLib = "OrphanedTypeLib";
        public const string CatInvalidComClsid = "InvalidComClsid";
        public const string CatInvalidFonts = "InvalidFonts";
        public const string CatInstallerReferences = "InstallerReferences";

        private readonly IReadOnlyList<RegistryCategoryInfo> _categories = new List<RegistryCategoryInfo>
        {
            new RegistryCategoryInfo
            {
                Id = CatOrphanedTypeLib,
                Name = "Osierocone biblioteki TypeLib",
                Description = "Zablokowane w trybie podstawowym (wymaga EnableIntermediateTier = true).",
                Tier = CleaningTier.Intermediate,
                IsEnabledByDefault = false
            },
            new RegistryCategoryInfo
            {
                Id = CatInvalidComClsid,
                Name = "Nieprawidłowe obiekty COM / CLSID",
                Description = "Zablokowane w trybie podstawowym (wymaga EnableIntermediateTier = true).",
                Tier = CleaningTier.Intermediate,
                IsEnabledByDefault = false
            },
            new RegistryCategoryInfo
            {
                Id = CatInvalidFonts,
                Name = "Brakujące wpisy czcionek (Fonts)",
                Description = "Zablokowane w trybie podstawowym (wymaga EnableIntermediateTier = true).",
                Tier = CleaningTier.Intermediate,
                IsEnabledByDefault = false
            },
            new RegistryCategoryInfo
            {
                Id = CatInstallerReferences,
                Name = "Referencje instalatorów (Installer)",
                Description = "Zablokowane w trybie podstawowym (wymaga EnableIntermediateTier = true).",
                Tier = CleaningTier.Intermediate,
                IsEnabledByDefault = false
            }
        };

        public CleaningTier Tier
        {
            get { return CleaningTier.Intermediate; }
        }

        public IReadOnlyList<RegistryCategoryInfo> Categories
        {
            get { return _categories; }
        }

        public IEnumerable<RegistryFinding> ScanCategory(string categoryId, PathValidator validator, CancellationToken ct)
        {
            if (!FeatureFlags.IsTierAllowed(CleaningTier.Intermediate))
            {
                throw new InvalidOperationException(
                    "CleaningTier.Intermediate is locked at compile time by FeatureFlags.EnableIntermediateTier = false.");
            }

            ct.ThrowIfCancellationRequested();

            switch (categoryId)
            {
                case CatOrphanedTypeLib:
                    // TODO: Implement HKLM\SOFTWARE\Classes\TypeLib scanning with 64/32-bit view + PathValidator.
                    return new List<RegistryFinding>();

                case CatInvalidComClsid:
                    // TODO: Implement InprocServer32/LocalServer32 verification excluding system/shell handlers.
                    return new List<RegistryFinding>();

                case CatInvalidFonts:
                    // TODO: Implement HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts verification against %WINDIR%\Fonts.
                    return new List<RegistryFinding>();

                case CatInstallerReferences:
                    // TODO: Implement Installer\Folders and UpgradeCodes validation with strict MSI safeguards.
                    return new List<RegistryFinding>();

                default:
                    return new List<RegistryFinding>();
            }
        }
    }
}
