using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Data;
using CClight.Core;
using CClight.Junk;
using CClight.Registry;
using CClight.UI;
using Microsoft.Win32;

namespace CClight
{
    public partial class MainWindow : Window
    {
        private enum ActiveTab
        {
            Junk,
            Registry,
            Backups,
            Changelog
        }

        private readonly JunkScanner _junkScanner = new JunkScanner();
        private readonly JunkCleaner _junkCleaner = new JunkCleaner();
        private readonly ExclusionsService _exclusionsService = new ExclusionsService();
        private readonly RegistryBackupService _backupService = new RegistryBackupService();
        private readonly RegistryScanner _registryScanner;
        private readonly RegistryCleaner _registryCleaner;

        private readonly ObservableCollection<CategoryCardViewModel> _junkCards = new ObservableCollection<CategoryCardViewModel>();
        private readonly ObservableCollection<CategoryCardViewModel> _junkLockedCards = new ObservableCollection<CategoryCardViewModel>();
        private readonly ObservableCollection<JunkFinding> _junkFindings = new ObservableCollection<JunkFinding>();
        private ICollectionView _junkFindingsView;
        private Dictionary<string, JunkRule> _junkRuleMap = new Dictionary<string, JunkRule>(StringComparer.OrdinalIgnoreCase);

        private readonly ObservableCollection<CategoryCardViewModel> _regCards = new ObservableCollection<CategoryCardViewModel>();
        private readonly ObservableCollection<CategoryCardViewModel> _regLockedCards = new ObservableCollection<CategoryCardViewModel>();
        private readonly ObservableCollection<RegistryFinding> _regFindings = new ObservableCollection<RegistryFinding>();
        private readonly ObservableCollection<BackupFileInfo> _backups = new ObservableCollection<BackupFileInfo>();
        private ICollectionView _regFindingsView;

        private ActiveTab _activeTab = ActiveTab.Junk;
        private CancellationTokenSource _cts;
        private bool _isBusy;

        public MainWindow()
        {
            InitializeComponent();

            _registryScanner = new RegistryScanner(_exclusionsService);
            _registryCleaner = new RegistryCleaner(_backupService, _exclusionsService);

            TierBadgeText.Text = FeatureFlags.EnableIntermediateTier
                ? "Tryb: Podstawowy + Średnio zaawansowany"
                : "Tryb: Podstawowy (Średnio zaawansowany — zablokowany)";

            InitializeJunkCategories();
            InitializeRegistryCategories();
            InitializeGridViews();
            RefreshBackupsList();
            UpdateActionButtons();
        }

        private void InitializeJunkCategories()
        {
            var ruleSet = JunkRuleLoader.LoadFromFile();
            _junkRuleMap = new Dictionary<string, JunkRule>(StringComparer.OrdinalIgnoreCase);

            _junkCards.Clear();
            _junkLockedCards.Clear();

            foreach (var rule in ruleSet.Rules)
            {
                if (rule == null || string.IsNullOrWhiteSpace(rule.Id)) continue;
                _junkRuleMap[rule.Id] = rule;

                var vm = new CategoryCardViewModel
                {
                    Id = rule.Id,
                    GroupName = rule.Category,
                    Title = rule.Name,
                    Description = rule.MinAgeHours > 0
                        ? string.Format("Reguła {0} (pomija pliki młodsze niż {1}h)", rule.Category, rule.MinAgeHours)
                        : string.Format("Reguła {0}", rule.Category),
                    Tier = rule.ParsedTier,
                    ShowSize = true,
                    IsEnabled = rule.EnabledByDefault
                };

                if (vm.IsLocked)
                {
                    _junkLockedCards.Add(vm);
                }
                else
                {
                    _junkCards.Add(vm);
                }
            }

            JunkCardsControl.ItemsSource = _junkCards;
            JunkLockedCardsControl.ItemsSource = _junkLockedCards;
        }

        private void InitializeRegistryCategories()
        {
            _regCards.Clear();
            _regLockedCards.Clear();

            foreach (var cat in _registryScanner.GetAllCategories())
            {
                var vm = new CategoryCardViewModel
                {
                    Id = cat.Id,
                    GroupName = cat.Tier.ToString(),
                    Title = cat.Name,
                    Description = cat.Description,
                    Tier = cat.Tier,
                    ShowSize = false,
                    IsEnabled = cat.IsEnabledByDefault
                };

                if (vm.IsLocked)
                {
                    _regLockedCards.Add(vm);
                }
                else
                {
                    _regCards.Add(vm);
                }
            }

            RegCardsControl.ItemsSource = _regCards;
            RegLockedCardsControl.ItemsSource = _regLockedCards;
        }

        private void InitializeGridViews()
        {
            _junkFindingsView = CollectionViewSource.GetDefaultView(_junkFindings);
            _junkFindingsView.Filter = FilterJunkFinding;
            JunkResultsGrid.ItemsSource = _junkFindingsView;

            _regFindingsView = CollectionViewSource.GetDefaultView(_regFindings);
            _regFindingsView.Filter = FilterRegFinding;
            RegResultsGrid.ItemsSource = _regFindingsView;

            BackupsGrid.ItemsSource = _backups;
        }

        private bool FilterJunkFinding(object obj)
        {
            var item = obj as JunkFinding;
            if (item == null) return false;

            string query = JunkFilterBox != null ? JunkFilterBox.Text : null;
            if (string.IsNullOrWhiteSpace(query)) return true;

            string q = query.Trim();
            return (item.FullPath != null && item.FullPath.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (item.RuleName != null && item.RuleName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (item.Category != null && item.Category.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private bool FilterRegFinding(object obj)
        {
            var item = obj as RegistryFinding;
            if (item == null) return false;

            string query = RegFilterBox != null ? RegFilterBox.Text : null;
            if (string.IsNullOrWhiteSpace(query)) return true;

            string q = query.Trim();
            return (item.CategoryName != null && item.CategoryName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (item.FullRegPath != null && item.FullRegPath.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (item.DisplayValueName != null && item.DisplayValueName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (item.Reason != null && item.Reason.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private void Nav_Checked(object sender, RoutedEventArgs e)
        {
            if (JunkView == null || RegistryView == null || BackupsView == null || ChangelogView == null) return;

            if (NavJunkRadio.IsChecked == true)
            {
                _activeTab = ActiveTab.Junk;
                JunkView.Visibility = Visibility.Visible;
                RegistryView.Visibility = Visibility.Collapsed;
                BackupsView.Visibility = Visibility.Collapsed;
                ChangelogView.Visibility = Visibility.Collapsed;
            }
            else if (NavRegistryRadio.IsChecked == true)
            {
                _activeTab = ActiveTab.Registry;
                JunkView.Visibility = Visibility.Collapsed;
                RegistryView.Visibility = Visibility.Visible;
                BackupsView.Visibility = Visibility.Collapsed;
                ChangelogView.Visibility = Visibility.Collapsed;
            }
            else if (NavBackupsRadio.IsChecked == true)
            {
                _activeTab = ActiveTab.Backups;
                JunkView.Visibility = Visibility.Collapsed;
                RegistryView.Visibility = Visibility.Collapsed;
                BackupsView.Visibility = Visibility.Visible;
                ChangelogView.Visibility = Visibility.Collapsed;
                RefreshBackupsList();
            }
            else
            {
                _activeTab = ActiveTab.Changelog;
                JunkView.Visibility = Visibility.Collapsed;
                RegistryView.Visibility = Visibility.Collapsed;
                BackupsView.Visibility = Visibility.Collapsed;
                ChangelogView.Visibility = Visibility.Visible;
            }

            UpdateActionButtons();
        }

        private void ToggleTheme_Click(object sender, RoutedEventArgs e)
        {
            bool nextDark = !ThemeManager.IsDark;
            ThemeManager.ApplyTheme(nextDark);
            ThemeToggleBtn.Content = nextDark ? "Jasny" : "Ciemny";
        }

        private void OpenExclusions_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new ExclusionsWindow(_exclusionsService) { Owner = this };
            dlg.ShowDialog();
        }

        private async void ScanButton_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;

            if (_activeTab == ActiveTab.Junk)
            {
                await RunJunkScanAsync();
            }
            else if (_activeTab == ActiveTab.Registry)
            {
                await RunRegistryScanAsync();
            }
        }

        private async Task RunJunkScanAsync()
        {
            var selectedRules = _junkCards
                .Where(c => c.IsEnabled && _junkRuleMap.ContainsKey(c.Id))
                .Select(c => _junkRuleMap[c.Id])
                .ToList();

            if (selectedRules.Count == 0)
            {
                StatusSummaryText.Text = "Zaznacz co najmniej jedną kategorię plików-śmieci do skanowania.";
                return;
            }

            SetBusyState(true);
            _junkFindings.Clear();
            MainProgressBar.IsIndeterminate = false;
            MainProgressBar.Value = 0;

            foreach (var card in _junkCards)
            {
                card.ItemCount = 0;
                card.TotalBytes = 0;
                card.HasScanned = false;
            }

            _cts = new CancellationTokenSource();
            var progress = new Progress<JunkScanProgress>(p =>
            {
                if (p.TotalRules > 0)
                {
                    MainProgressBar.Value = (p.ProcessedRules * 100.0) / p.TotalRules;
                }
                StatusSummaryText.Text = string.Format(
                    "Skanowanie: {0} ({1} elem., {2})",
                    p.CurrentRuleName,
                    p.FindingsCount,
                    JunkFinding.FormatBytes(p.TotalBytes));
            });

            try
            {
                DiagnosticsLogService.LogInfo(string.Format("Start skanowania plików-śmieci ({0} reguł).", selectedRules.Count));
                var result = await _junkScanner.ScanAsync(selectedRules, _cts.Token, progress);

                foreach (var finding in result.Findings)
                {
                    _junkFindings.Add(finding);
                }

                foreach (var card in _junkCards)
                {
                    if (!card.IsEnabled) continue;
                    card.HasScanned = true;
                    JunkRuleSummary summary;
                    if (result.RuleSummaries.TryGetValue(card.Id, out summary))
                    {
                        card.ItemCount = summary.ItemCount;
                        card.TotalBytes = summary.TotalBytes;
                    }
                }

                int skippedInUse = result.Skipped.Count(s => s.Reason == JunkSkipReason.InUseOrLocked);
                int skippedFresh = result.Skipped.Count(s => s.Reason == JunkSkipReason.TooFresh);
                StatusSummaryText.Text = string.Format(
                    "Podgląd plików: znaleziono {0} elem. ({1}). Pominięto: {2} w użyciu, {3} zbyt świeżych.",
                    result.Findings.Count,
                    JunkFinding.FormatBytes(result.TotalBytes),
                    skippedInUse,
                    skippedFresh);
                MainProgressBar.Value = 100;
                DiagnosticsLogService.LogInfo(string.Format(
                    "Zakończono skanowanie plików: {0} elem., {1} B, pominięto w użyciu={2}, świeże={3}.",
                    result.Findings.Count,
                    result.TotalBytes,
                    skippedInUse,
                    skippedFresh));
            }
            catch (OperationCanceledException)
            {
                StatusSummaryText.Text = "Skanowanie plików anulowane.";
                MainProgressBar.Value = 0;
                DiagnosticsLogService.LogInfo("Skanowanie plików anulowane przez użytkownika.");
            }
            catch (Exception ex)
            {
                StatusSummaryText.Text = "Błąd skanowania: " + ex.Message;
                DiagnosticsLogService.LogError("Błąd skanowania plików-śmieci.", ex);
            }
            finally
            {
                DisposeCts();
                SetBusyState(false);
            }
        }

        private async Task RunRegistryScanAsync()
        {
            var enabledIds = _regCards.Where(c => c.IsEnabled).Select(c => c.Id).ToList();
            if (enabledIds.Count == 0)
            {
                StatusSummaryText.Text = "Zaznacz co najmniej jedną kategorię rejestru do skanowania.";
                return;
            }

            SetBusyState(true);
            _regFindings.Clear();
            MainProgressBar.IsIndeterminate = false;
            MainProgressBar.Value = 0;

            foreach (var card in _regCards)
            {
                card.ItemCount = 0;
                card.HasScanned = false;
            }

            _cts = new CancellationTokenSource();
            var progress = new Progress<RegistryScanProgress>(p =>
            {
                if (p.TotalCategories > 0)
                {
                    MainProgressBar.Value = (p.ProcessedCategories * 100.0) / p.TotalCategories;
                }
                StatusSummaryText.Text = string.Format(
                    "Skanowanie rejestru: {0} (znaleziono {1})",
                    p.CurrentCategoryName,
                    p.FindingsCount);
            });

            try
            {
                DiagnosticsLogService.LogInfo(string.Format("Start skanowania rejestru ({0} kategorii).", enabledIds.Count));
                var result = await _registryScanner.ScanAsync(enabledIds, _cts.Token, progress);
                foreach (var finding in result.Findings)
                {
                    _regFindings.Add(finding);
                }

                foreach (var card in _regCards)
                {
                    if (!card.IsEnabled) continue;
                    card.HasScanned = true;
                    int count;
                    if (result.CategoryCounts.TryGetValue(card.Id, out count))
                    {
                        card.ItemCount = count;
                    }
                }

                StatusSummaryText.Text = string.Format(
                    "Podgląd rejestru: znaleziono {0} bezpiecznych wpisów do przeglądu.",
                    result.Findings.Count);
                MainProgressBar.Value = 100;
                DiagnosticsLogService.LogInfo(string.Format("Zakończono skanowanie rejestru: znaleziono {0} wpisów.", result.Findings.Count));
            }
            catch (OperationCanceledException)
            {
                StatusSummaryText.Text = "Skanowanie rejestru anulowane.";
                MainProgressBar.Value = 0;
                DiagnosticsLogService.LogInfo("Skanowanie rejestru anulowane przez użytkownika.");
            }
            catch (Exception ex)
            {
                StatusSummaryText.Text = "Błąd skanowania rejestru: " + ex.Message;
                DiagnosticsLogService.LogError("Błąd skanowania rejestru.", ex);
            }
            finally
            {
                DisposeCts();
                SetBusyState(false);
            }
        }

        private async void CleanButton_Click(object sender, RoutedEventArgs e)
        {
            if (_isBusy) return;

            if (_activeTab == ActiveTab.Junk)
            {
                await RunJunkCleanAsync();
            }
            else if (_activeTab == ActiveTab.Registry)
            {
                await RunRegistryCleanAsync();
            }
        }

        private async Task RunJunkCleanAsync()
        {
            var selected = _junkFindings.Where(f => f.IsSelected).ToList();
            if (selected.Count == 0)
            {
                StatusSummaryText.Text = "Brak zaznaczonych plików do usunięcia.";
                return;
            }

            long selectedBytes = selected.Sum(f => f.SizeBytes);
            var confirm = MessageBox.Show(
                this,
                string.Format("Usunąć {0} zaznaczonych pozycji ({1})?", selected.Count, JunkFinding.FormatBytes(selectedBytes)),
                "Potwierdzenie czyszczenia plików — CClight",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (confirm != MessageBoxResult.Yes) return;

            SetBusyState(true);
            MainProgressBar.Value = 0;
            _cts = new CancellationTokenSource();

            var progress = new Progress<JunkScanProgress>(p =>
            {
                if (p.TotalRules > 0)
                {
                    MainProgressBar.Value = (p.ProcessedRules * 100.0) / p.TotalRules;
                }
                StatusSummaryText.Text = string.Format("Czyszczenie: {0}...", p.CurrentRuleName);
            });

            try
            {
                DiagnosticsLogService.LogInfo(string.Format("Start czyszczenia plików ({0} zaznaczonych pozycji).", selected.Count));
                var report = await _junkCleaner.CleanAsync(selected, _junkRuleMap, _cts.Token, progress);

                var skippedPaths = new HashSet<string>(report.Skipped.Select(s => s.Path), StringComparer.OrdinalIgnoreCase);
                for (int i = _junkFindings.Count - 1; i >= 0; i--)
                {
                    var item = _junkFindings[i];
                    if (item.IsSelected && !skippedPaths.Contains(item.FullPath))
                    {
                        _junkFindings.RemoveAt(i);
                    }
                }

                StatusSummaryText.Text = string.Format(
                    "Usunięto {0} plików ({1}). Pominięto (w użyciu): {2}, inne pominięte: {3}.",
                    report.DeletedCount,
                    JunkFinding.FormatBytes(report.DeletedBytes),
                    report.SkippedInUseCount,
                    report.SkippedTooFreshCount + report.SkippedReparsePointCount + report.SkippedOtherCount);
                MainProgressBar.Value = 100;
                DiagnosticsLogService.LogInfo(string.Format(
                    "Zakończono czyszczenie plików: usunięto {0} ({1} B), pominięto w użyciu={2}.",
                    report.DeletedCount,
                    report.DeletedBytes,
                    report.SkippedInUseCount));
            }
            catch (OperationCanceledException)
            {
                StatusSummaryText.Text = "Czyszczenie plików anulowane.";
                DiagnosticsLogService.LogInfo("Czyszczenie plików anulowane przez użytkownika.");
            }
            catch (Exception ex)
            {
                StatusSummaryText.Text = "Błąd czyszczenia plików: " + ex.Message;
                DiagnosticsLogService.LogError("Błąd czyszczenia plików.", ex);
            }
            finally
            {
                DisposeCts();
                SetBusyState(false);
            }
        }

        private async Task RunRegistryCleanAsync()
        {
            var selected = _regFindings.Where(f => f.IsSelected).ToList();
            if (selected.Count == 0)
            {
                StatusSummaryText.Text = "Brak zaznaczonych wpisów rejestru do usunięcia.";
                return;
            }

            var confirm = MessageBox.Show(
                this,
                string.Format(
                    "Usunąć {0} zaznaczonych wpisów rejestru?\n\nPrzed zmianą zostanie automatycznie utworzony plik kopii zapasowej .reg (UTF-16 LE) w katalogu Backups\\.",
                    selected.Count),
                "Potwierdzenie czyszczenia rejestru — CClight",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (confirm != MessageBoxResult.Yes) return;

            SetBusyState(true);
            MainProgressBar.Value = 0;
            _cts = new CancellationTokenSource();

            var progress = new Progress<RegistryScanProgress>(p =>
            {
                if (p.TotalCategories > 0)
                {
                    MainProgressBar.Value = (p.ProcessedCategories * 100.0) / p.TotalCategories;
                }
                StatusSummaryText.Text = string.Format("Czyszczenie rejestru: {0}...", p.CurrentCategoryName);
            });

            try
            {
                DiagnosticsLogService.LogInfo(string.Format("Start czyszczenia rejestru ({0} zaznaczonych wpisów).", selected.Count));
                var report = await _registryCleaner.CleanAsync(selected, _cts.Token, progress);

                for (int i = _regFindings.Count - 1; i >= 0; i--)
                {
                    if (_regFindings[i].IsSelected)
                    {
                        _regFindings.RemoveAt(i);
                    }
                }

                StatusSummaryText.Text = string.Format(
                    "Usunięto {0} wpisów rejestru (pominięto: {1}). Backup: {2} ({3}).",
                    report.DeletedCount,
                    report.SkippedCount,
                    Path.GetFileName(report.BackupFilePath ?? string.Empty),
                    JunkFinding.FormatBytes(report.BackupSizeBytes));
                MainProgressBar.Value = 100;
                DiagnosticsLogService.LogInfo(string.Format(
                    "Zakończono czyszczenie rejestru: usunięto {0}, pominięto {1}, backup={2}.",
                    report.DeletedCount,
                    report.SkippedCount,
                    report.BackupFilePath));
            }
            catch (OperationCanceledException)
            {
                StatusSummaryText.Text = "Czyszczenie rejestru anulowane.";
                DiagnosticsLogService.LogInfo("Czyszczenie rejestru anulowane przez użytkownika.");
            }
            catch (Exception ex)
            {
                DiagnosticsLogService.LogError("Błąd czyszczenia rejestru.", ex);
                MessageBox.Show(this, "Operacja przerwana: " + ex.Message, "CClight", MessageBoxButton.OK, MessageBoxImage.Error);
                StatusSummaryText.Text = "Błąd czyszczenia rejestru: " + ex.Message;
            }
            finally
            {
                RefreshBackupsList();
                DisposeCts();
                SetBusyState(false);
            }
        }

        private void CancelButton_Click(object sender, RoutedEventArgs e)
        {
            if (_cts != null && !_cts.IsCancellationRequested)
            {
                _cts.Cancel();
                StatusSummaryText.Text = "Anulowanie operacji...";
            }
        }

        private void SetBusyState(bool busy)
        {
            _isBusy = busy;
            UpdateActionButtons();
        }

        private void UpdateActionButtons()
        {
            if (ScanButton == null || CancelButton == null || CleanButton == null) return;

            bool isReadOnlyTab = _activeTab == ActiveTab.Backups || _activeTab == ActiveTab.Changelog;
            ScanButton.IsEnabled = !_isBusy && !isReadOnlyTab;
            CancelButton.IsEnabled = _isBusy;

            if (_isBusy || isReadOnlyTab)
            {
                CleanButton.IsEnabled = false;
            }
            else if (_activeTab == ActiveTab.Junk)
            {
                CleanButton.IsEnabled = _junkFindings.Count > 0;
            }
            else
            {
                CleanButton.IsEnabled = _regFindings.Count > 0;
            }
        }

        private void DisposeCts()
        {
            if (_cts != null)
            {
                _cts.Dispose();
                _cts = null;
            }
        }

        private void JunkFilterBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
        {
            if (_junkFindingsView != null) _junkFindingsView.Refresh();
        }

        private void RegFilterBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
        {
            if (_regFindingsView != null) _regFindingsView.Refresh();
        }

        private void JunkSelectAll_Click(object sender, RoutedEventArgs e)
        {
            foreach (var item in _junkFindings) item.IsSelected = true;
        }

        private void JunkDeselectAll_Click(object sender, RoutedEventArgs e)
        {
            foreach (var item in _junkFindings) item.IsSelected = false;
        }

        private void RegSelectAll_Click(object sender, RoutedEventArgs e)
        {
            foreach (var item in _regFindings) item.IsSelected = true;
        }

        private void RegDeselectAll_Click(object sender, RoutedEventArgs e)
        {
            foreach (var item in _regFindings) item.IsSelected = false;
        }

        private void OpenInRegedit_Click(object sender, RoutedEventArgs e)
        {
            var finding = RegResultsGrid.SelectedItem as RegistryFinding;
            if (finding == null) return;

            try
            {
                using (var regeditKey = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit"))
                {
                    if (regeditKey != null)
                    {
                        regeditKey.SetValue("LastKey", "Komputer\\" + finding.FullRegPath, RegistryValueKind.String);
                    }
                }

                Process.Start(new ProcessStartInfo("regedit.exe") { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Nie udało się otworzyć Edytora Rejestru: " + ex.Message, "CClight", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void AddFindingToExclusions_Click(object sender, RoutedEventArgs e)
        {
            var finding = RegResultsGrid.SelectedItem as RegistryFinding;
            if (finding == null) return;

            _exclusionsService.AddKeyPath(finding.FullRegPath);
            _regFindings.Remove(finding);
            UpdateActionButtons();
            StatusSummaryText.Text = "Dodano do wykluczeń: " + finding.FullRegPath;
        }

        private void RefreshBackupsList()
        {
            if (BackupsGrid == null) return;
            var backups = _backupService.ListBackups();
            _backups.Clear();
            foreach (var backup in backups)
            {
                _backups.Add(backup);
            }

            if (BackupsEmptyState != null)
            {
                BackupsEmptyState.Visibility = _backups.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            }

            DiagnosticsLogService.LogInfo(string.Format(
                "Odświeżono listę kopii zapasowych ({0}): {1} plików .reg.",
                _backupService.BackupsDirectory,
                _backups.Count));
        }

        private void RefreshBackups_Click(object sender, RoutedEventArgs e)
        {
            RefreshBackupsList();
        }

        private void OpenBackupsFolder_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (!Directory.Exists(_backupService.BackupsDirectory))
                {
                    Directory.CreateDirectory(_backupService.BackupsDirectory);
                }
                Process.Start(new ProcessStartInfo("explorer.exe", _backupService.BackupsDirectory) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Nie udało się otworzyć folderu Backups: " + ex.Message, "CClight", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private async void RestoreBackup_Click(object sender, RoutedEventArgs e)
        {
            var selected = BackupsGrid.SelectedItem as BackupFileInfo;
            if (selected == null)
            {
                MessageBox.Show(this, "Wybierz plik .reg z listy kopii zapasowych.", "CClight", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var confirm = MessageBox.Show(
                this,
                string.Format("Przywrócić wpisy rejestru z pliku:\n{0}?", selected.FileName),
                "Przywracanie kopii zapasowej — CClight",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (confirm != MessageBoxResult.Yes) return;

            var result = await _backupService.RestoreBackupAsync(selected.FullPath);
            MessageBox.Show(
                this,
                result.Item2,
                "CClight",
                MessageBoxButton.OK,
                result.Item1 ? MessageBoxImage.Information : MessageBoxImage.Error);
            StatusSummaryText.Text = result.Item2;
        }

        private async void CreateRestorePoint_Click(object sender, RoutedEventArgs e)
        {
            StatusSummaryText.Text = "Tworzenie Punktu Przywracania Systemu (WMI)...";
            var result = await RegistryBackupService.TryCreateSystemRestorePointAsync("CClight Manual Restore Point");
            MessageBox.Show(
                this,
                result.Item2,
                "Punkt Przywracania Systemu — CClight",
                MessageBoxButton.OK,
                result.Item1 ? MessageBoxImage.Information : MessageBoxImage.Warning);
            StatusSummaryText.Text = result.Item2;
        }

        private void OpenSystemRestore_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                string system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
                string rstruiPath = Path.Combine(system32, "rstrui.exe");
                Process.Start(new ProcessStartInfo(File.Exists(rstruiPath) ? rstruiPath : "rstrui.exe")
                {
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    this,
                    "Nie udało się uruchomić Przywracania systemu (rstrui.exe): " + ex.Message,
                    "CClight",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }
    }
}
