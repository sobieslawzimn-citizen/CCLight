using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization.Json;
using CClight.Core;

namespace CClight.Junk
{
    /// <summary>
    /// Loads declarative junk rules from JSON without external dependencies.
    /// </summary>
    public static class JunkRuleLoader
    {
        public static JunkRuleSet LoadFromFile(string filePath = null)
        {
            string target = string.IsNullOrWhiteSpace(filePath) ? AppPaths.RulesFilePath : filePath;
            if (!File.Exists(target))
            {
                return new JunkRuleSet { Version = 1, Rules = new List<JunkRule>() };
            }

            using (var stream = File.OpenRead(target))
            {
                var serializer = new DataContractJsonSerializer(typeof(JunkRuleSet));
                var ruleSet = serializer.ReadObject(stream) as JunkRuleSet;
                if (ruleSet == null)
                {
                    return new JunkRuleSet { Version = 1, Rules = new List<JunkRule>() };
                }

                if (ruleSet.Rules == null)
                {
                    ruleSet.Rules = new List<JunkRule>();
                }

                foreach (var rule in ruleSet.Rules)
                {
                    rule.Paths = DeduplicateRulePaths(rule.Paths);
                    if (rule.IncludePatterns == null || rule.IncludePatterns.Count == 0)
                    {
                        rule.IncludePatterns = new List<string> { "*" };
                    }
                    if (rule.ExcludePatterns == null) rule.ExcludePatterns = new List<string>();
                    if (rule.ProcessNames == null) rule.ProcessNames = new List<string>();
                }

                return ruleSet;
            }
        }

        private static List<string> DeduplicateRulePaths(List<string> rawPaths)
        {
            var result = new List<string>();
            if (rawPaths == null)
            {
                return result;
            }

            var seenNormalized = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in rawPaths)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;

                string expanded = Environment.ExpandEnvironmentVariables(raw.Trim());
                string key = expanded;
                if (expanded.IndexOf('%') < 0 && expanded.IndexOf('*') < 0 && expanded.IndexOf('?') < 0)
                {
                    try
                    {
                        key = Path.GetFullPath(expanded).TrimEnd('\\');
                    }
                    catch
                    {
                        key = expanded.TrimEnd('\\');
                    }
                }

                if (seenNormalized.Add(key))
                {
                    result.Add(raw);
                }
            }

            return result;
        }
    }
}
