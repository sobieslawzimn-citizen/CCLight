using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using CClight.Core;

namespace CClight.Registry
{
    /// <summary>
    /// Coordinates registry scanning across registered providers while enforcing
    /// FeatureFlags, SafetyWhitelist, and user Exclusions.
    /// </summary>
    public sealed class RegistryScanner
    {
        private readonly IReadOnlyList<IRegistryRuleProvider> _providers;
        private readonly ExclusionsService _exclusions;
        private readonly PathValidator _validator;

        public RegistryScanner(
            ExclusionsService exclusions = null,
            PathValidator validator = null,
            IEnumerable<IRegistryRuleProvider> providers = null)
        {
            _exclusions = exclusions ?? new ExclusionsService();
            _validator = validator ?? new PathValidator();
            _providers = providers != null
                ? providers.ToList()
                : new List<IRegistryRuleProvider>
                {
                    new BasicRegistryRules(),
                    new IntermediateRegistryRules()
                };
        }

        public IReadOnlyList<RegistryCategoryInfo> GetAllCategories()
        {
            var list = new List<RegistryCategoryInfo>();
            foreach (var provider in _providers)
            {
                list.AddRange(provider.Categories);
            }
            return list;
        }

        public Task<RegistryScanResult> ScanAsync(
            IEnumerable<string> enabledCategoryIds,
            CancellationToken ct,
            IProgress<RegistryScanProgress> progress = null)
        {
            return Task.Run(() => ScanInternal(enabledCategoryIds, ct, progress), ct);
        }

        private RegistryScanResult ScanInternal(
            IEnumerable<string> enabledCategoryIds,
            CancellationToken ct,
            IProgress<RegistryScanProgress> progress)
        {
            var result = new RegistryScanResult();
            var enabledSet = new HashSet<string>(
                enabledCategoryIds ?? Enumerable.Empty<string>(),
                StringComparer.OrdinalIgnoreCase);

            var tasks = new List<Tuple<IRegistryRuleProvider, RegistryCategoryInfo>>();
            foreach (var provider in _providers)
            {
                foreach (var cat in provider.Categories)
                {
                    if (enabledSet.Contains(cat.Id))
                    {
                        tasks.Add(Tuple.Create(provider, cat));
                    }
                }
            }

            int total = tasks.Count;
            int processed = 0;

            foreach (var task in tasks)
            {
                ct.ThrowIfCancellationRequested();
                var provider = task.Item1;
                var category = task.Item2;

                // Hard tier lock enforcement before invoking any provider.
                if (!FeatureFlags.IsTierAllowed(provider.Tier) || !FeatureFlags.IsTierAllowed(category.Tier))
                {
                    result.Warnings.Add(string.Format("Pominięto kategorię '{0}' (zablokowany poziom Intermediate).", category.Name));
                    processed++;
                    ReportProgress(progress, category.Name, processed, total, result.Findings.Count);
                    continue;
                }

                IEnumerable<RegistryFinding> rawFindings = provider.ScanCategory(category.Id, _validator, ct);
                int catCount = 0;

                foreach (var finding in rawFindings)
                {
                    ct.ThrowIfCancellationRequested();
                    if (finding == null) continue;
                    if (!FeatureFlags.IsTierAllowed(finding.Tier)) continue;
                    if (SafetyWhitelist.IsProtected(finding.FullRegPath, finding.ValueName, finding.ValueData)) continue;
                    if (_exclusions.IsExcluded(finding.FullRegPath, finding.ValueName, finding.ValueData)) continue;

                    result.Findings.Add(finding);
                    catCount++;
                }

                result.CategoryCounts[category.Id] = catCount;
                processed++;
                ReportProgress(progress, category.Name, processed, total, result.Findings.Count);
            }

            return result;
        }

        private static void ReportProgress(
            IProgress<RegistryScanProgress> progress,
            string categoryName,
            int processed,
            int total,
            int findingsCount)
        {
            if (progress == null) return;
            progress.Report(new RegistryScanProgress
            {
                CurrentCategoryName = categoryName,
                ProcessedCategories = processed,
                TotalCategories = total,
                FindingsCount = findingsCount
            });
        }
    }
}
