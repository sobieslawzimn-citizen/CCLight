# Security Policy

## Scope & Safety Guarantees

CClight is designed around conservative, transparent defaults:

- **No telemetry, no network calls, no background services.**
- **Dry-run first:** scanning never modifies files or registry keys.
- **Mandatory Registry Backup:** every registry cleaning session exports affected keys to `Backups\reg_backup_YYYYMMDD_HHMMSS.reg` (UTF-16 LE) and verifies size > 0 bytes before deleting anything.
- **Hardcoded Safety Whitelist:** critical system keys (`SAM`, `SECURITY`, `BCD`, `HARDWARE`, `Session Manager`, `Policies`) and security vendor entries are always skipped.
- **Compile-time Tier Lock:** `CleaningTier.Intermediate` is disabled at compile time via `FeatureFlags.EnableIntermediateTier = false`.

## Reporting a Vulnerability or False Positive

If you discover a false positive rule, path-parsing bypass, or security issue:

1. Do **not** open a public issue with an exploit if it compromises system integrity; instead, contact the maintainers privately via GitHub Security Advisories.
2. Include your Windows version, exact registry key or file rule involved, and steps to reproduce.
