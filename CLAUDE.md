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
- Gałęzie `agent/anonimizacja/<temat>`; do `main` scalam sam po zielonym CI (D-006), merge bez przepisywania historii.
- Commity bez podpisu Claude (D-006).
- Każda zmiana reguł: test (nazwa testu wskazuje punkt diagnozy) + podbicie `__version__` (trafia do `DeidentificationMethod`).
- Kod, komentarze, commity po angielsku; README po polsku (dla użytkownika w szpitalu).
