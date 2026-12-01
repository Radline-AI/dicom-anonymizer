# CLAUDE.md — dicom-anonymizer

Repo projektu ArthroScan. Zespół agentów i zasady: `../arthroscan-agents/` (ZESPOL.md, DECISIONS.md, VISION.md).
Agent tego repo: anonimizacja. Inni agenci tu nie piszą — notka do skrzynki: `node ../arthroscan-agents/ops/tasks.mjs note anonimizacja <od> "<tekst>"`.
Diagnoza stanu (2026-12-01): `../arthroscan-agents/praca/diagnoza/dicom-anonymizer.md`.

## Jak uruchomić
- Rdzeń (Linux, bez GUI): `python3 -m venv v && v/bin/pip install "pydicom>=3.0.1,<4" numpy`.
  `anonymize_dicom.py` importuje `gooey` na górze — bez wxPython funkcje da się zaimportować tylko z atrapą
  (`../arthroscan-agents/praca/diagnoza/dicom-anonymizer-narzedzia/stub/gooey.py` na `sys.path`).
- Testy: na razie brak w repo. Sprawdzenie zgodności z PS3.15 E.1-1 i przebieg end-to-end na syntetykach:
  `../arthroscan-agents/praca/diagnoza/dicom-anonymizer-narzedzia/` (`parse_e11.py`, `harness.py`, `e2e.py`).
- GUI / `.exe` (Windows): `poetry install && poetry run python anonymize_dicom.py`; build: workflow `build_windows.yml` (push do `main`).

## Zasady repo
- Dane pacjentów: D-002 (surowych nie czytasz; dane i wagi nie do gita — pilnuje hak pre-commit).
  Testy tylko na plikach syntetycznych z wymyślonymi danymi. CSV mapowania (`_mapping_CONFIDENTIAL_*`) to klucz
  pseudonimizacji — nigdy do repo.
- Anonimizację prawdziwych danych ze szpitala uruchamia właściciel (D-002 pkt 4).
- Gałęzie: `agent/anonimizacja/<temat>`; `main` scala właściciel po zielonych testach (ZESPOL „Koniec sesji”).
  Push do `main` buduje `.exe` (CI).
- Każda zmiana reguł anonimizacji: test regresji pokrycia PS3.15 E.1-1 + podbicie `SCRIPT_VERSION`
  (trafia do `DeidentificationMethod` w plikach).
- Identyfikatory i komentarze w kodzie po angielsku; commity po angielsku, krótko (jak w historii repo).
