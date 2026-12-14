using System;
using System.IO;

namespace CClight.Core
{
    /// <summary>
    /// Portable filesystem locations anchored to the application executable directory.
    /// </summary>
    public static class AppPaths
    {
        public static string BaseDirectory
        {
            get { return AppDomain.CurrentDomain.BaseDirectory; }
        }

        public static string RulesDirectory
        {
            get { return Path.Combine(BaseDirectory, "rules"); }
        }

        public static string RulesFilePath
        {
            get { return Path.Combine(RulesDirectory, "junk_rules.json"); }
        }

        public static string BackupsDirectory
        {
            get { return Path.Combine(BaseDirectory, "Backups"); }
        }

        public static string ExclusionsFilePath
        {
            get { return Path.Combine(BaseDirectory, "exclusions.json"); }
        }

        public static string LogsDirectory
        {
            get { return Path.Combine(BaseDirectory, "Logs"); }
        }
    }
}
