using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CClight.Core;
using CClight.Registry;
using Microsoft.Win32;
using Xunit;

namespace CClight.Tests
{
    public sealed class RegistrySecurityAndBackupTests
    {
        [Theory]
        [InlineData(@"HKEY_LOCAL_MACHINE\SAM\Domains\Account")]
        [InlineData(@"HKEY_LOCAL_MACHINE\SECURITY\Policy")]
        [InlineData(@"HKEY_LOCAL_MACHINE\BCD00000000\Objects")]
        [InlineData(@"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION")]
        [InlineData(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager")]
        [InlineData(@"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows")]
        [InlineData(@"HKEY_CURRENT_USER\Software\Bitdefender\Agent")]
        [InlineData(@"HKEY_LOCAL_MACHINE\SOFTWARE\KasperskyLab")]
        [InlineData(@"HKEY_LOCAL_MACHINE\SOFTWARE\ESET\ESET Security")]
        [InlineData(@"HKEY_LOCAL_MACHINE\SOFTWARE\Malwarebytes")]
        [InlineData(@"HKEY_LOCAL_MACHINE\SOFTWARE\CrowdStrike")]
        [InlineData(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender")]
        public void SafetyWhitelist_ProtectsSystemKeysAndSecurityVendors(string fullKeyPath)
        {
            Assert.True(SafetyWhitelist.IsProtected(fullKeyPath, "TestValue", "TestData"));
        }

        [Fact]
        public async Task IntermediateRegistryTier_IsHardLocked_WhenFlagIsFalse()
        {
            Assert.False(FeatureFlags.EnableIntermediateTier);

            var intermediateProvider = new IntermediateRegistryRules();
            Assert.Throws<InvalidOperationException>(() =>
                intermediateProvider.ScanCategory(
                    IntermediateRegistryRules.CatOrphanedTypeLib,
                    new PathValidator(),
                    CancellationToken.None));

            var scanner = new RegistryScanner(
                exclusions: new ExclusionsService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".json")),
                providers: new IRegistryRuleProvider[] { intermediateProvider });

            var result = await scanner.ScanAsync(
                new[]
                {
                    IntermediateRegistryRules.CatOrphanedTypeLib,
                    IntermediateRegistryRules.CatInvalidComClsid,
                    IntermediateRegistryRules.CatInvalidFonts,
                    IntermediateRegistryRules.CatInstallerReferences
                },
                CancellationToken.None);

            Assert.Empty(result.Findings);
            Assert.Equal(4, result.Warnings.Count);
        }

        [Fact]
        public void RegistryBackupService_FormatsValidUtf16LeRegContent()
        {
            var snapshots = new List<RegKeySnapshot>
            {
                new RegKeySnapshot
                {
                    FullKeyPath = @"HKEY_CURRENT_USER\Software\CClightTest",
                    Values = new List<RegValueSnapshot>
                    {
                        new RegValueSnapshot { Name = "AppPath", Kind = RegistryValueKind.String, Data = @"C:\Program Files\Test\app.exe" },
                        new RegValueSnapshot { Name = "Count", Kind = RegistryValueKind.DWord, Data = 42 },
                        new RegValueSnapshot { Name = "", Kind = RegistryValueKind.String, Data = "DefaultValue" }
                    }
                }
            };

            string regContent = RegistryBackupService.ExportToRegContent(snapshots);

            Assert.StartsWith("Windows Registry Editor Version 5.00\r\n\r\n", regContent);
            Assert.Contains(@"[HKEY_CURRENT_USER\Software\CClightTest]", regContent);
            Assert.Contains("\"AppPath\"=\"C:\\\\Program Files\\\\Test\\\\app.exe\"", regContent);
            Assert.Contains("\"Count\"=dword:0000002a", regContent);
            Assert.Contains("@=\"DefaultValue\"", regContent);

            string tempRegPath = Path.Combine(Path.GetTempPath(), "cclight_test_" + Guid.NewGuid().ToString("N") + ".reg");
            try
            {
                var utf16LeBom = new UnicodeEncoding(false, true);
                File.WriteAllText(tempRegPath, regContent, utf16LeBom);

                byte[] rawBytes = File.ReadAllBytes(tempRegPath);
                Assert.True(rawBytes.Length > 2);
                // Verify UTF-16 LE BOM (FF FE)
                Assert.Equal(0xFF, rawBytes[0]);
                Assert.Equal(0xFE, rawBytes[1]);
            }
            finally
            {
                if (File.Exists(tempRegPath)) File.Delete(tempRegPath);
            }
        }

        [Fact]
        public void UnusedFileExtensions_ChecksHklmHkcuHkcr_AndRespectsMetadataAndSubkeys()
        {
            // 1. ProgID exists only in HKCU\Software\Classes -> NOT unused (false)
            Assert.False(BasicRegistryRules.IsUnusedFileExtension(
                ".custom",
                "CustomUserProgId",
                contentType: null,
                perceivedType: null,
                subKeyNames: new string[0],
                progIdExistsInHklm: _ => false,
                progIdExistsInHkcu: p => p == "CustomUserProgId",
                progIdExistsInHkcr: _ => false));

            // 2. ProgID exists in merged HKCR -> NOT unused (false)
            Assert.False(BasicRegistryRules.IsUnusedFileExtension(
                ".custom",
                "MergedProgId",
                contentType: null,
                perceivedType: null,
                subKeyNames: new string[0],
                progIdExistsInHklm: _ => false,
                progIdExistsInHkcu: _ => false,
                progIdExistsInHkcr: p => p == "MergedProgId"));

            // 3. Content Type / PerceivedType / OpenWithProgids / OpenWithList / PersistentHandler -> NOT unused (false)
            Assert.False(BasicRegistryRules.IsUnusedFileExtension(
                ".custom", "MissingProgId", "text/plain", null, new string[0], _ => false, _ => false, _ => false));
            Assert.False(BasicRegistryRules.IsUnusedFileExtension(
                ".custom", "MissingProgId", null, "text", new string[0], _ => false, _ => false, _ => false));
            Assert.False(BasicRegistryRules.IsUnusedFileExtension(
                ".custom", "MissingProgId", null, null, new[] { "OpenWithProgids" }, _ => false, _ => false, _ => false));
            Assert.False(BasicRegistryRules.IsUnusedFileExtension(
                ".custom", "MissingProgId", null, null, new[] { "OpenWithList" }, _ => false, _ => false, _ => false));
            Assert.False(BasicRegistryRules.IsUnusedFileExtension(
                ".custom", "MissingProgId", null, null, new[] { "PersistentHandler" }, _ => false, _ => false, _ => false));

            // 4. Truly orphaned extension: missing in HKLM, HKCU, HKCR, no metadata, no subkeys -> unused (true)
            Assert.True(BasicRegistryRules.IsUnusedFileExtension(
                ".deadext",
                "DeadApp.File",
                contentType: null,
                perceivedType: null,
                subKeyNames: new string[0],
                progIdExistsInHklm: _ => false,
                progIdExistsInHkcu: _ => false,
                progIdExistsInHkcr: _ => false));
        }
    }
}
