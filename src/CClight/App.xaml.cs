using System;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using CClight.Core;

namespace CClight
{
    public partial class App : Application
    {
        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            DispatcherUnhandledException += OnDispatcherUnhandledException;
            AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

            DiagnosticsLogService.LogInfo("Uruchomiono CClight v1.0.0-dev (hotfix). BaseDirectory=" + AppPaths.BaseDirectory);
        }

        private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            DiagnosticsLogService.LogError("Nieobsłużony wyjątek wątku UI (DispatcherUnhandledException).", e.Exception);
            MessageBox.Show(
                "Wystąpił nieoczekiwany błąd interfejsu:\n" + e.Exception.Message + "\n\nSzczegóły zapisano w folderze Logs\\.",
                "Błąd — CClight",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            e.Handled = true;
        }

        private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            var ex = e.ExceptionObject as Exception;
            DiagnosticsLogService.LogError("Krytyczny wyjątek domeny aplikacji (UnhandledException).", ex);
        }

        private static void OnUnobservedTaskException(object sender, UnobservedTaskExceptionEventArgs e)
        {
            DiagnosticsLogService.LogError("Niezaobserwowany wyjątek zadania asynchronicznego (UnobservedTaskException).", e.Exception);
            e.SetObserved();
        }
    }
}
