using System;
using System.IO;
using System.Text;

namespace CClight.Core
{
    /// <summary>
    /// Thread-safe, exception-safe file logger writing INFO and ERROR entries to Logs\.
    /// Never throws exceptions back to callers.
    /// </summary>
    public sealed class DiagnosticsLogService
    {
        private static readonly Lazy<DiagnosticsLogService> DefaultInstance =
            new Lazy<DiagnosticsLogService>(() => new DiagnosticsLogService(AppPaths.LogsDirectory));

        private readonly object _syncRoot = new object();
        private readonly string _logsDirectory;

        public DiagnosticsLogService(string logsDirectory = null)
        {
            _logsDirectory = string.IsNullOrWhiteSpace(logsDirectory)
                ? AppPaths.LogsDirectory
                : logsDirectory;
        }

        public string LogsDirectory
        {
            get { return _logsDirectory; }
        }

        public static DiagnosticsLogService Default
        {
            get { return DefaultInstance.Value; }
        }

        public static void LogInfo(string message)
        {
            Default.WriteInfo(message);
        }

        public static void LogError(string message, Exception ex = null)
        {
            Default.WriteError(message, ex);
        }

        public void WriteInfo(string message)
        {
            WriteEntry("INFO", message, null);
        }

        public void WriteError(string message, Exception ex = null)
        {
            WriteEntry("ERROR", message, ex);
        }

        public string GetDailyLogPath(DateTime localNow)
        {
            return Path.Combine(_logsDirectory, string.Format("cclight_{0:yyyyMMdd}.log", localNow));
        }

        public string GetErrorLogPath(DateTime localNow)
        {
            return Path.Combine(_logsDirectory, string.Format("cclight_errors_{0:yyyyMMdd}.log", localNow));
        }

        private void WriteEntry(string level, string message, Exception ex)
        {
            try
            {
                DateTime now = DateTime.Now;
                var sb = new StringBuilder();
                sb.Append('[').Append(now.ToString("yyyy-MM-dd HH:mm:ss")).Append("] ");
                sb.Append('[').Append(level).Append("] ");
                sb.Append(message ?? string.Empty);

                if (ex != null)
                {
                    sb.Append(" | ").Append(ex.GetType().FullName).Append(": ").Append(ex.Message);
                    if (!string.IsNullOrWhiteSpace(ex.StackTrace))
                    {
                        sb.AppendLine();
                        sb.Append(ex.StackTrace);
                    }
                }

                string line = sb.ToString();

                lock (_syncRoot)
                {
                    if (!Directory.Exists(_logsDirectory))
                    {
                        Directory.CreateDirectory(_logsDirectory);
                    }

                    File.AppendAllText(GetDailyLogPath(now), line + Environment.NewLine, Encoding.UTF8);

                    if (string.Equals(level, "ERROR", StringComparison.Ordinal))
                    {
                        File.AppendAllText(GetErrorLogPath(now), line + Environment.NewLine, Encoding.UTF8);
                    }
                }
            }
            catch
            {
                // Logging must never crash the application.
            }
        }
    }
}
