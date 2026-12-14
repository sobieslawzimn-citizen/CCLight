using System;
using System.Collections.Generic;
using CClight.Registry;
using Xunit;

namespace CClight.Tests
{
    public sealed class PathValidatorTests
    {
        private sealed class FakeProbe : IFileSystemProbe
        {
            private readonly HashSet<string> _files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            private readonly HashSet<string> _dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            private readonly HashSet<string> _mounted = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "C:\\" };

            public FakeProbe WithFile(string path) { _files.Add(path); return this; }
            public FakeProbe WithDir(string path) { _dirs.Add(path); return this; }
            public FakeProbe WithMountedDrive(string root) { _mounted.Add(root); return this; }

            public bool FileExists(string path) { return _files.Contains(path); }
            public bool DirectoryExists(string path) { return _dirs.Contains(path); }
            public bool IsDriveMounted(string driveRoot) { return _mounted.Contains(driveRoot); }
        }

        private static string FakeExpandEnv(string input)
        {
            return input
                .Replace("%SystemRoot%", @"C:\Windows")
                .Replace("%ProgramFiles%", @"C:\Program Files")
                .Replace("%ProgramFiles(x86)%", @"C:\Program Files (x86)");
        }

        [Fact]
        public void ValidatePath_ExpandsEnvVars_AndReportsExistsOrMissing()
        {
            var probe = new FakeProbe()
                .WithFile(@"C:\Windows\System32\calc.exe")
                .WithFile(@"C:\Program Files (x86)\Legacy\tool.exe");

            var validator = new PathValidator(probe, FakeExpandEnv);

            var existsSys = validator.ValidatePath(@"%SystemRoot%\System32\calc.exe");
            Assert.Equal(PathValidationStatus.Exists, existsSys.Status);
            Assert.Equal(@"C:\Windows\System32\calc.exe", existsSys.NormalizedPath);

            var existsX86 = validator.ValidatePath(@"%ProgramFiles(x86)%\Legacy\tool.exe");
            Assert.Equal(PathValidationStatus.Exists, existsX86.Status);

            var missing = validator.ValidatePath(@"%ProgramFiles%\RemovedApp\app.exe");
            Assert.Equal(PathValidationStatus.Missing, missing.Status);
            Assert.Equal(@"C:\Program Files\RemovedApp\app.exe", missing.NormalizedPath);
        }

        [Fact]
        public void ValidatePath_HandlesQuotedPathsWithCliArguments()
        {
            var probe = new FakeProbe().WithFile(@"C:\Program Files\My App\launcher.exe");
            var validator = new PathValidator(probe, FakeExpandEnv);

            var resExists = validator.ValidatePath("\"%ProgramFiles%\\My App\\launcher.exe\" --minimized /autostart");
            Assert.Equal(PathValidationStatus.Exists, resExists.Status);
            Assert.Equal(@"C:\Program Files\My App\launcher.exe", resExists.NormalizedPath);

            var resMissing = validator.ValidatePath("\"C:\\Program Files\\Ghost App\\ghost.exe\" -silent");
            Assert.Equal(PathValidationStatus.Missing, resMissing.Status);
            Assert.Equal(@"C:\Program Files\Ghost App\ghost.exe", resMissing.NormalizedPath);
        }

        [Fact]
        public void ValidatePath_StripsAtPrefixAndResourceIndexSuffix()
        {
            var probe = new FakeProbe().WithFile(@"C:\Windows\System32\shell32.dll");
            var validator = new PathValidator(probe, FakeExpandEnv);

            var res = validator.ValidatePath(@"@%SystemRoot%\System32\shell32.dll,-33057");
            Assert.Equal(PathValidationStatus.Exists, res.Status);
            Assert.Equal(@"C:\Windows\System32\shell32.dll", res.NormalizedPath);

            var resMissing = validator.ValidatePath(@"@C:\Missing\res.dll,-101");
            Assert.Equal(PathValidationStatus.Missing, resMissing.Status);
            Assert.Equal(@"C:\Missing\res.dll", resMissing.NormalizedPath);
        }

        [Theory]
        [InlineData("ms-resource://App/Resources/Title")]
        [InlineData("shell:AppsFolder\\Microsoft.WindowsCalculator_8wekyb3d8bbwe!App")]
        [InlineData("https://example.com/app")]
        [InlineData("http://localhost:8080/status")]
        [InlineData(@"\\fileserver\share\installer.exe")]
        [InlineData(@"Z:\Portable\tool.exe")]
        public void ValidatePath_SkipsNonLocalSchemes_Unc_AndUnmountedDrives(string raw)
        {
            var probe = new FakeProbe(); // Only C:\ is mounted
            var validator = new PathValidator(probe, FakeExpandEnv);

            var res = validator.ValidatePath(raw);
            Assert.Equal(PathValidationStatus.Skipped, res.Status);
        }

        [Theory]
        [InlineData(@"C:\Program Files\Bitdefender\bdagent.exe")]
        [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe")]
        [InlineData(@"C:\Program Files (x86)\Kaspersky Lab\avp.exe")]
        [InlineData(@"C:\Program Files\ESET\ESET Security\egui.exe")]
        [InlineData(@"C:\Program Files\Malwarebytes\Anti-Malware\mbam.exe")]
        [InlineData(@"C:\Program Files\CrowdStrike\CSFalconService.exe")]
        public void ValidatePath_SkipsSecurityVendorsWhitelist(string raw)
        {
            var probe = new FakeProbe();
            var validator = new PathValidator(probe, FakeExpandEnv);

            var res = validator.ValidatePath(raw);
            Assert.Equal(PathValidationStatus.Skipped, res.Status);
        }

        [Fact]
        public void ValidatePath_Wow64Redirect_FindsFileInSysWOW64_OnlyForExactSystem32Prefix()
        {
            var probe = new FakeProbe()
                .WithFile(@"C:\Windows\SysWOW64\legacy32.dll")
                .WithFile(@"C:\Apps\SysWOW64\other.dll");

            var validator = new PathValidator(probe, FakeExpandEnv);

            // Registry32 (WOW64): %SystemRoot%\System32\legacy32.dll resolves to C:\Windows\SysWOW64\legacy32.dll -> Exists
            var redirected = validator.ValidatePath(@"%SystemRoot%\System32\legacy32.dll", allowDirectory: false, checkWow64Redirect: true);
            Assert.Equal(PathValidationStatus.Exists, redirected.Status);
            Assert.Equal(@"C:\Windows\SysWOW64\legacy32.dll", redirected.NormalizedPath);

            // Registry64 (no redirect): C:\Windows\System32\legacy32.dll does not exist -> Missing
            var direct = validator.ValidatePath(@"%SystemRoot%\System32\legacy32.dll", allowDirectory: false, checkWow64Redirect: false);
            Assert.Equal(PathValidationStatus.Missing, direct.Status);

            // Non-prefix path containing "\System32\" must NEVER be rewritten to SysWOW64
            var nonPrefix = validator.ValidatePath(@"C:\Apps\System32\other.dll", allowDirectory: false, checkWow64Redirect: true);
            Assert.Equal(PathValidationStatus.Missing, nonPrefix.Status);
        }
    }
}
