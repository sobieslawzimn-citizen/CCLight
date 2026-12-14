# CCLight

[![POBIERZ / DOWNLOAD](https://img.shields.io/badge/POBIERZ_%2F_DOWNLOAD-CCLight_v1.0.0_Portable_%28ZIP%29-2ea44f?style=for-the-badge)](https://github.com/sobieslawzimn-citizen/CCLight/releases/latest)

![Windows](https://img.shields.io/badge/Windows-8%20%7C%2010%20%7C%2011-0078D6?style=flat-square)
![Licencja](https://img.shields.io/badge/Licencja-MIT-blue?style=flat-square)
![Telemetria](https://img.shields.io/badge/Telemetria-Brak-2ea44f?style=flat-square)

> **Jak pobrać gotowy program (Windows):** kliknij zielony przycisk **POBIERZ / DOWNLOAD** powyżej, a następnie w sekcji **Assets** na dole strony wydania kliknij plik `CCLight-v1.0.0-portable.zip`. Przycisk `Code` na górze repozytorium służy wyłącznie do pobrania kodu źródłowego.
>
> **Wszystkie wersje:** [Przejdź do listy wydań (Releases)](https://github.com/sobieslawzimn-citizen/CCLight/releases)

**CCLight** to lekka, otwartoźródłowa i w pełni przenośna (Portable) aplikacja desktopowa dla systemu Windows (8.0, 8.1, 10, 11), łącząca wyłącznie dwie funkcje:
1. **Czyszczenie plików-śmieci (Junk Files)** w oparciu o edytowalny zestaw reguł `rules/junk_rules.json`.
2. **Bezpieczne czyszczenie rejestru (Safe Registry Cleaner)** z obowiązkowym automatycznym backupem `.reg` przed każdą zmianą.

> **EN Summary:** *CCLight is a lightweight, zero-telemetry, open-source portable Windows cleaner (.NET Framework 4.6.2, WPF) combining rule-based junk file cleanup and conservative registry cleaning with mandatory UTF-16 LE `.reg` backups.*

> **Nota prawna:** CCLight jest całkowicie niezależnym projektem open-source na licencji MIT i jest projektem odrębnym względem firm Piriform oraz Gen Digital.

---

## Główne funkcje i mechanizmy bezpieczeństwa

- **Czysta architektura:** aplikacja działa wyłącznie na żądanie, bez telemetrii, reklam, usług w tle oraz autostartu.
- **Podgląd domyślny (Dry-Run):** główna akcja `Skanuj (Podgląd)` służy wyłącznie do bezpiecznej analizy bez modyfikowania dysku i rejestru.
- **Ochrona przed pułapką WOW64:** jawne skanowanie obu widoków rejestru (`Registry64` oraz `Registry32`) oraz poprawna obsługa przekierowania `%SystemRoot%\System32\` → `%SystemRoot%\SysWOW64\`.
- **Ochrona przed symlinkami:** pomijanie `FileAttributes.ReparsePoint` (dowiązań symbolicznych i punktów połączenia) podczas skanowania i usuwania plików.
- **Reguła świeżości i blokad I/O:** domyślne pomijanie plików w `%TEMP%` i logach młodszych niż 24 godziny oraz bezpieczne omijanie plików używanych przez inne procesy.
- **Twarda biała lista (`SafetyWhitelist`):** ochrona kluczowych gałęzi systemowych (`SAM`, `SECURITY`, `BCD`, `HARDWARE`, `Session Manager`, `Policies`) oraz wpisów oprogramowania antywirusowego/EDR.
- **Obowiązkowy backup `.reg` (UTF-16 LE):** przed usunięciem jakiegokolwiek wpisu rejestru tworzony jest plik `Backups\reg_backup_YYYYMMDD_HHMMSS.reg` z weryfikacją rozmiaru > 0 B, z funkcją przywracania (`reg.exe import`) oraz opcjonalnym Punktem Przywracania Systemu (WMI).
- **Wbudowane logi diagnostyczne:** zapis zdarzeń i wyjątków do `Logs\cclight_YYYYMMDD.log`.
- **Furtka `Intermediate` zablokowana w kodzie:** reguły średnio zaawansowane są twardo wyłączone stałą kompilacji `Core/FeatureFlags.cs -> EnableIntermediateTier = false`.

Szczegóły polityki bezpieczeństwa znajdziesz w pliku [SECURITY.md](SECURITY.md) oraz w macierzy ryzyk [docs/RISK_MATRIX.md](docs/RISK_MATRIX.md).

---

## Pobieranie i uruchomienie (Portable)

Gotowe paczki przenośne publikowane są w sekcji **[Latest Release](https://github.com/sobieslawzimn-citizen/CCLight/releases/latest)**:

1. Pobierz plik `CCLight-v1.0.0-portable.zip` (oraz opcjonalnie `CCLight-v1.0.0-portable.zip.sha256`).
2. Opcjonalnie zweryfikuj integralność archiwum w PowerShell przed uruchomieniem:
   ```powershell
   Get-FileHash .\CCLight-v1.0.0-portable.zip -Algorithm SHA256
   ```
   Oczekiwana suma kontrolna dla wersji `v1.0.0`:
   ```text
   03ab5c8ec60d2798b222c52183ab7842f75e8f7ddf6a1a131b5b7b5a190a0c59
   ```
3. Rozpakuj archiwum do dowolnego folderu (np. na pulpit lub pendrive) i uruchom `CCLight.exe`.

### Antivirus & SmartScreen

- **Czysta kompilacja:** binarka stanowi deterministyczną kompilację .NET Framework 4.6.2 bez packerów (UPX, Costura.Fody), obfuskacji oraz zewnętrznych bibliotek DLL.
- **SmartScreen:** aplikacje `.exe` pobierane z Internetu bez płatnego certyfikatu EV mogą wywołać standardowy komunikat Windows Defender SmartScreen. Autentyczność pliku można potwierdzić sumą SHA-256 lub samodzielną kompilacją ze źródeł.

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
├── SECURITY.md               # Polityka bezpieczeństwa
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

## Wymagania i kompilacja ze źródeł

- Windows 8.0 / 8.1 / 10 / 11 (x64 oraz x86, kompilacja `AnyCPU`, wyłączone `Prefer 32-bit`)
- .NET Framework 4.6.2 lub nowszy (wbudowany w Windows 10/11)
- Do kompilacji ze źródeł: .NET 8 SDK lub Visual Studio 2022 / MSBuild

```powershell
dotnet build CClight.sln -c Release
dotnet test CClight.sln -c Release --no-build
```

## Licencja

Projekt udostępniany na licencji [MIT](LICENSE).
