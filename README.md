# CCLight

[![POBIERZ / DOWNLOAD](https://img.shields.io/badge/POBIERZ_%2F_DOWNLOAD-CCLight_v1.0.0_Portable_(ZIP)-2ea44f?style=for-the-badge)](https://github.com/sobieslawzimn-citizen/CCLight/releases/download/v1.0.0/CCLight-v1.0.0-portable.zip)

> **Bezpośrednie pobieranie (Windows):** kliknij zielony przycisk powyżej lub przejdź do sekcji [Wszystkie wydania (Releases)](https://github.com/sobieslawzimn-citizen/CCLight/releases/latest).

**CCLight** to lekka, otwartoźródłowa i w pełni przenośna (Portable) aplikacja desktopowa dla systemu Windows (8.0, 8.1, 10, 11), łącząca wyłącznie dwie funkcje:
1. **Czyszczenie plików-śmieci (Junk Files)** w oparciu o edytowalny zestaw reguł `rules/junk_rules.json`.
2. **Bezpieczne czyszczenie rejestru (Safe Registry Cleaner)** z obowiązkowym automatycznym backupem `.reg` przed każdą zmianą.

> **EN Summary:** *CCLight is a lightweight, zero-telemetry, open-source portable Windows cleaner (.NET Framework 4.6.2, WPF) combining rule-based junk file cleanup and conservative registry cleaning with mandatory UTF-16 LE `.reg` backups.*

> **Nota prawna:** CCLight jest całkowicie niezależnym projektem open-source na licencji MIT i nie jest powiązany z firmą Piriform ani Gen Digital.

---

## Główne funkcje i mechanizmy bezpieczeństwa

- **Brak telemetrii, brak reklam, brak usługi w tle i brak autostartu.**
- **Podgląd domyślny (Dry-Run):** główna akcja `Skanuj (Podgląd)` nigdy nie modyfikuje dysku ani rejestru.
- **Ochrona przed pułapką WOW64:** jawne skanowanie obu widoków rejestru (`Registry64` oraz `Registry32`) oraz poprawna obsługa przekierowania `%SystemRoot%\System32\` → `%SystemRoot%\SysWOW64\`.
- **Ochrona przed symlinkami:** pomijanie `FileAttributes.ReparsePoint` (dowiązań symbolicznych i punktów połączenia) podczas skanowania i usuwania plików.
- **Reguła świeżości i blokad I/O:** domyślne pomijanie plików w `%TEMP%` i logach młodszych niż 24 godziny; pliki zablokowane przez inne procesy są bezpiecznie pomijane.
- **Twarda biała lista (`SafetyWhitelist`):** blokada kluczy systemowych (`SAM`, `SECURITY`, `BCD`, `HARDWARE`, `Session Manager`, `Policies`) oraz wpisów oprogramowania antywirusowego/EDR.
- **Obowiązkowy backup `.reg` (UTF-16 LE):** przed usunięciem jakiegokolwiek wpisu rejestru tworzony jest plik `Backups\reg_backup_YYYYMMDD_HHMMSS.reg` z weryfikacją rozmiaru > 0 B, z funkcją przywracania (`reg.exe import`) oraz opcjonalnym Punktem Przywracania Systemu (WMI).
- **Wbudowane logi diagnostyczne:** zapis zdarzeń i wyjątków do `Logs\cclight_YYYYMMDD.log`.
- **Furtka `Intermediate` zablokowana w kodzie:** reguły średnio zaawansowane są twardo blokowane stałą kompilacji `Core/FeatureFlags.cs -> EnableIntermediateTier = false`.

---

## Struktura repozytorium i paczki Portable

```text
CCLight/
├── src/CClight/              # Kod źródłowy WPF (.NET Framework 4.6.2, AnyCPU)
├── tests/CClight.Tests/      # Testy jednostkowe i integracyjne (xUnit)
├── rules/junk_rules.json     # Edytowalne reguły czyszczenia plików-śmieci
├── docs/RISK_MATRIX.md       # Macierz ryzyk i mechanizmów defensywnych
├── scripts/                  # Skrypt lokalnego pakowania Portable ZIP
├── .github/workflows/        # Pipeline CI/CD GitHub Actions
├── LICENSE                   # Licencja MIT
└── README.md
```

Po rozpakowaniu paczki Portable struktura katalogu roboczego wygląda następująco:

```text
CCLight-v1.0.0-portable/
├── CCLight.exe               # Plik wykonywalny (wymaga uprawnień Administratora)
├── rules/junk_rules.json     # Reguły plików-śmieci
├── Backups/                  # Automatyczne kopie zapasowe rejestru (.reg)
├── Logs/                     # Lokalne logi diagnostyczne
├── LICENSE
└── README.md
```

---

## Pobieranie (Releases)

Gotowe wydania przenośne (`.zip`) publikowane są w zakładce **[Releases](../../releases)** na GitHubie:
1. Pobierz `CCLight-v1.0.0-portable.zip` oraz plik sumy kontrolnej `CCLight-v1.0.0-portable.zip.sha256`.
2. Zweryfikuj integralność archiwum w PowerShell przed uruchomieniem:
   ```powershell
   Get-FileHash .\CCLight-v1.0.0-portable.zip -Algorithm SHA256
   ```
3. Rozpakuj archiwum do dowolnego folderu (np. na pulpit lub pendrive) i uruchom `CCLight.exe`.

### Antivirus & SmartScreen

- **Brak packerów i obfuskacji:** binarka nie używa UPX, Costura.Fody ani żadnych narzędzi obfuskujących — jest to czysta, deterministyczna kompilacja .NET Framework 4.6.2 bez zewnętrznych bibliotek DLL.
- **SmartScreen:** niepodpisane komercyjnym certyfikatem EV pliki `.exe` pobrane z Internetu mogą wywołać komunikat Windows Defender SmartScreen. Możesz zweryfikować sumę SHA-256 lub skompilować aplikację samodzielnie ze źródeł.

---

## Wymagania i kompilacja ze źródeł

- Windows 8.0 / 8.1 / 10 / 11 (x64 oraz x86, kompilacja `AnyCPU`, wyłączone `Prefer 32-bit`)
- .NET Framework 4.6.2 lub nowszy (wbudowany w Windows 10/11)
- Do kompilacji ze źródeł: .NET 8 SDK lub Visual Studio 2022 / MSBuild

```powershell
dotnet build CClight.sln -c Release
dotnet test CClight.sln -c Release --no-build
```

## Licencja

[MIT](LICENSE)
