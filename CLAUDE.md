# CLAUDE.md — dicom-anonymizer

Repo projektu ArthroScan. Zespół agentów i zasady: `../arthroscan-agents/` (ZESPOL.md, DECISIONS.md, VISION.md).
Agent tego repo: anonimizacja. Inni agenci tu nie piszą — notka do skrzynki: `node ../arthroscan-agents/ops/tasks.mjs note anonimizacja <od> "<tekst>"`.
Diagnoza stanu v1 (2026-12-01): `../arthroscan-agents/praca/diagnoza/dicom-anonymizer.md`.

## Jak uruchomić
- Rdzeń + testy (każdy system, bez wx): `poetry install --no-root && poetry run pytest -s` — drukuje pokrycie PS3.15 E.1-1.
- CLI: `poetry run python -m dicom_anonymizer WEJSCIE WYJSCIE -m POUFNE` (opcje: `--help`, README).
- GUI / exe (Windows): `poetry install --no-root --with gui,build`; build jak w `.github/workflows/ci.yml`.
- Syntetyczny zbiór do ręcznych prób: `poetry run python -m tests.make_synthetic` → `tests/fixtures/synthetic/in`
  (jedyne miejsce, gdzie strażnik danych pozwala czytać pliki DICOM).
- Tabela PS3.15: `python tools/gen_ps315.py part15.xml dicom_anonymizer/ps315_table.py` (XML z dicom.nema.org).

## Zasady repo
- Dane pacjentów: D-002 (surowych nie czytasz; z prawdziwych danych tylko liczności; dane i wagi nie do gita).
  Testy tylko na plikach syntetycznych z wymyślonymi danymi (`tests/synthetic.py`). Pliki z mapping-dir
  (klucz, `_mapping_CONFIDENTIAL_*`) to klucz pseudonimizacji — nigdy do repo.
- Anonimizację prawdziwych danych ze szpitala uruchamia właściciel.
- Każda zmiana kodu (nie tylko `*.md`): D-008, ZESPOL „Jakość kodu” — wymagania przed kodem w
  `../arthroscan-agents/praca/zadania/anonimizacja/<temat>.md` (wzór `szablony/wymagania.md`), testy najpierw (padają
  na starym kodzie), przegląd nie-autora: `node ops/przeglad.mjs zlec dicom-anonymizer main..<gałąź> --wymagania <plik>
  --autor anonimizacja` (świeże podagenty, polecenie dokładnie z narzędzia). Hak `reference-transaction` odrzuca kod
  na `main` bez raportu w `praca/przeglady/dicom-anonymizer/`.
- Gałęzie `agent/anonimizacja/<temat>` tylko lokalnie; do `main` scalam sam przy `Wynik: scalić` i zielonych testach,
  merge bez przepisywania historii; wypycham tylko `main`.
- Pominięte testy: `-ra` w `pyproject.toml` wypisuje je z liczbą i powodem w podsumowaniu pytest (D-008 pkt 6) — nie usuwać.
- Commity bez podpisu Claude (D-006).
- Każda zmiana reguł: test (nazwa testu wskazuje punkt diagnozy) + podbicie `__version__` (trafia do `DeidentificationMethod`).
- Kod, komentarze, commity po angielsku; README po polsku (dla użytkownika w szpitalu).
