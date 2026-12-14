namespace CClight.Core
{
    /// <summary>
    /// Cleaning aggressiveness tiers supported by CClight engines.
    /// </summary>
    public enum CleaningTier
    {
        /// <summary>
        /// Safe, conservative rules enabled in standard portable releases.
        /// </summary>
        Basic = 0,

        /// <summary>
        /// Deeper system caches and registry categories (e.g. Windows Update cache, COM/TypeLib).
        /// Locked at compile time unless explicitly enabled via <see cref="FeatureFlags.EnableIntermediateTier"/>.
        /// </summary>
        Intermediate = 1
    }

    /// <summary>
    /// Compile-time defense-in-depth feature flags.
    /// </summary>
    public static class FeatureFlags
    {
        /// <summary>
        /// Hard compile-time lock for the Intermediate cleaning tier.
        ///
        /// PROCEDURE TO UNLOCK IN A FUTURE VERSION:
        /// 1. Implement and unit-test all stubbed Intermediate registry rules in
        ///    Registry/IntermediateRegistryRules.cs and verify Intermediate entries
        ///    in rules/junk_rules.json.
        /// 2. Review Risk Matrix and backup/rollback guarantees for every Intermediate rule.
        /// 3. Intentionally switch this constant from <c>false</c> to <c>true</c> and rebuild.
        ///
        /// Note: Editing JSON config files or UI state CANNOT bypass this lock while false.
        /// </summary>
        public const bool EnableIntermediateTier = false;

        /// <summary>
        /// Returns true only when the given tier is permitted to scan or clean.
        /// </summary>
        public static bool IsTierAllowed(CleaningTier tier)
        {
            if (tier == CleaningTier.Basic)
            {
                return true;
            }

            if (tier == CleaningTier.Intermediate)
            {
                return EnableIntermediateTier;
            }

            return false;
        }
    }
}
