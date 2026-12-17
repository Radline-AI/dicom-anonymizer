# DICOM Anonymizer

Program do anonimizacji (pseudonimizacji) badań DICOM przed przekazaniem ich do projektu ArthroScan.
Usuwa dane pacjenta i lekarzy zgodnie z profilem **DICOM PS3.15 — Basic Application Level Confidentiality
Profile**, szpital i aparat zastępuje stałym skrótem, zostawia obraz i parametry aparatu potrzebne do analizy.

## Dla osoby w szpitalu — krok po kroku

1. Pobierz `DICOM-Anonymizer.exe` (Windows 10/11, bez instalacji) — od zespołu projektu albo z zakładki
   *Actions → CI → artefakt DICOM-Anonymizer-Windows* w repozytorium.
2. Przygotuj katalog wejściowy: **jeden podkatalog na pacjenta**, w środku dowolna struktura plików DICOM z PACS-a.
   ```
   wejscie\
     PACJENT_001\   ← nazwa podkatalogu = identyfikator pacjenta (np. numer z PACS); nie trafia do wyniku
       ...pliki DICOM...
     PACJENT_002\
   ```
3. Uruchom `DICOM-Anonymizer.exe` (dwuklik) i wskaż:
   - **input** — katalog wejściowy,
   - **output** — nowy, pusty katalog na wynik (ten katalog przekazujesz dalej). Do katalogu, w którym już coś jest,
     program nic nie zapisze i zakończy się komunikatem. Katalogu wejściowego nigdy nie zmienia,
   - **mapping-dir** — katalog na pliki **POUFNE** (klucz, tabela pacjentów i źródeł, dziennik) — **inny niż output
     i input** i niż katalog, który będzie przekazywany. Zostaje w szpitalu.
   Resztę ustawień zostaw domyślnie. Kliknij **Start**.
4. Na końcu program wypisze: ile plików zapisał, ile pominął do ręcznego przejrzenia i gdzie są pliki poufne.
5. Przekazujesz **tylko katalog output**. Katalog mapping-dir zostaje u Ciebie.

### Co program robi z danymi

| Dane | Co się dzieje |
|---|---|
| Imię i nazwisko, ID pacjenta | zastąpione pseudonimem `ANON_XXXXXXXXXX` (ten sam pacjent = ten sam pseudonim przy tym samym kluczu) |
| Data urodzenia, adres, telefon, inne ID | usunięte |
| Płeć, wiek | zachowane (wiek ≥ 90 lat zapisany jako 90) |
| Daty badania | przesunięte o losową dla pacjenta liczbę dni (do ±10 lat); odstępy między badaniami pacjenta zachowane; godziny wyzerowane |
| Szpital, oddział, nazwa stacji, nr seryjny aparatu | zastąpione stałym skrótem z kluczem (`INST_…`, `DEPT_…`, `STN_…`, `DEV_…`): ten sam szpital albo aparat = ten sam skrót przy tym samym kluczu, więc dane da się grupować po źródle bez nazwy |
| Adres szpitala, lekarze, technicy, numer badania (Accession) | usunięte |
| Opisy serii i badania | zostają tylko słowa techniczne z listy (np. `PD SAG FS`, `T1 COR 3D`); resztę (np. nazwisko lekarza) program usuwa |
| Identyfikatory UID | zastąpione nowymi, spójnymi w obrębie badania |
| Tagi prywatne producentów, nakładki (overlay) | usunięte |
| Nazwy plików i katalogów | nadane od nowa — nazwy z wejścia nie trafiają do wyniku |
| Obraz | bez zmian |

### Pliki pominięte (do ręcznego przejrzenia)

Program **nie zapisuje** plików, w których dane osobowe mogą być wpisane w sam obraz albo które nie są obrazem:
zrzuty ekranu i *secondary capture* (SC/OT), pliki z `BurnedInAnnotation=YES`, raporty (SR, PDF), stany prezentacji,
DICOMDIR. Lista jest w pliku `_quarantine_review_CONFIDENTIAL_*.csv` w mapping-dir. Zrzuty ekranu można dołączyć
opcją `--allow-secondary` dopiero po sprawdzeniu, że nie ma na nich nazwiska.

### Pliki poufne (mapping-dir)

| Plik | Po co | Uwaga |
|---|---|---|
| `_anonymizer_KEY_CONFIDENTIAL.txt` | klucz pseudonimów; ten sam klucz = te same pseudonimy przy kolejnych partiach danych | przechowuj bezpiecznie; utrata = nowi pacjenci dostaną pseudonimy niespójne z poprzednimi |
| `_mapping_CONFIDENTIAL_*.csv` | oryginalny ID ↔ pseudonim ↔ przesunięcie dat | **klucz pseudonimizacji (RODO art. 4 pkt 5)** — umożliwia odtworzenie tożsamości i dat |
| `_sources_CONFIDENTIAL_*.csv` | który skrót to który szpital, oddział, stacja, aparat (nazwy wielkimi literami) | ujawnia źródło danych |
| `_audit_log_CONFIDENTIAL_*.csv` | każdy plik: skąd, dokąd, sumy SHA-256, status | zawiera oryginalne ścieżki |
| `_quarantine_review_CONFIDENTIAL_*.csv` | pliki pominięte i powód | — |

Odtworzenie daty: `data_oryginalna = data_w_pliku − DateShiftDays` (z pliku mapowania).

## Wiersz poleceń

Ten sam program z argumentami działa bez okna (także `python anonymize_dicom.py …` albo `python -m dicom_anonymizer …`):

```
DICOM-Anonymizer.exe WEJSCIE WYJSCIE -m POUFNE [opcje]
```

| Opcja | Domyślnie | Znaczenie |
|---|---|---|
| `--profile research\|basic` | `research` | `research`: Basic Profile + płeć/wiek + przesunięte daty + oczyszczone opisy. `basic`: sam Basic Profile (bez płci, wieku, dat i opisów) |
| `--dates shift\|remove` | wg profilu | przesunąć daty (odwracalne z plikiem mapowania) albo usunąć |
| `--key-file PLIK` | `POUFNE/_anonymizer_KEY_CONFIDENTIAL.txt` | klucz pseudonimów (tworzony przy pierwszym uruchomieniu); musi leżeć poza output i input |
| `--legacy-ids` | wył. | pseudonimy i przesunięcia dat jak w wersji 1.x (SHA-256 bez klucza) — tylko do ponownej anonimizacji danych, które już mają pseudonimy z v1 |
| `--patient-id-source folder\|tag` | `folder` | skąd ID pacjenta: nazwa podkatalogu (pliki leżące bezpośrednio w wejściu: tag PatientID) albo zawsze tag PatientID |
| `--allow-secondary` | wył. | zapisuj też zrzuty ekranu SC/OT |
| `--no-mapping` | wył. | nie zapisuj plików mapowania pacjentów i źródeł (bez klucza pseudonimizacja staje się nieodwracalna) |
| `--prefix` | `ANON` | przedrostek pseudonimu |

Kod wyjścia: `0` — wszystko zapisane albo świadomie pominięte, `1` — błędy części plików (patrz dziennik), `2` — złe argumenty
(np. niepusty output, mapping-dir wewnątrz output albo input) — nic nie zapisano.

### Bezpieczne ustawienia domyślne i ich alternatywy

- **Pseudonimy z kluczem (HMAC-SHA256).** Bez klucza nie da się potwierdzić, że pseudonim należy do znanego ID pacjenta.
  Wersja 1.x liczyła pseudonim z SHA-256 samego ID (bez klucza) — kto zna ID, mógł go odtworzyć. Zgodność z danymi z v1:
  `--legacy-ids` (pseudonimy jak w v1; UID-y i tak nowe).
- **Daty przesunięte, przesunięcie zapisane w pliku mapowania** — odwracalne tylko z plikiem poufnym. Pełna nieodwracalność:
  `--dates remove` albo `--no-mapping` (i nieprzechowywanie klucza).

## Zgodność ze standardem

Reguły pochodzą wprost z tabeli **PS3.15 E.1-1** (wydanie w `dicom_anonymizer/ps315_table.py`, generowane skryptem
`tools/gen_ps315.py` z XML standardu). Test `tests/test_ps315_coverage.py` wstawia każdy atrybut tabeli do syntetycznego
pliku i sprawdza wynik — w CI drukuje pokrycie (obecnie 100% atrybutów obsłużonych zgodnie z profilem, oba profile).
W pliku wynikowym: `PatientIdentityRemoved=YES`, `DeidentificationMethod`, `DeidentificationMethodCodeSequence`
(kody CID 7050 użytych opcji), `LongitudinalTemporalInformationModified`.

Skróty źródła (`+SP` w `DeidentificationMethod`, decyzja D-009 projektu): dla nazwy szpitala, nazwy stacji i numeru
seryjnego tabela dopuszcza wartość zastępczą (D), więc skrót jest zgodny z profilem. Nazwa oddziału ma w tabeli tylko
„usuń” (X) — skrót w jej miejscu to jedyne świadome odstępstwo; test pokrycia je wypisuje. Oddział i stacja są liczone
w obrębie szpitala, numer seryjny w obrębie producenta (ta sama nazwa w dwóch szpitalach = różne skróty). Skrót liczony
jest z napisu w pliku: inny napis producenta albo szpitala (np. „SIEMENS” i „Siemens Healthineers” po aktualizacji
aparatu) daje inny skrót — które skróty to jedno źródło, widać w `_sources_CONFIDENTIAL_*`.

Ograniczenie: program nie rozpoznaje tekstu wpisanego w piksele (OCR). Chroni przed nim, pomijając typy obiektów, w których
taki tekst bywa (zrzuty ekranu, SC/OT, `BurnedInAnnotation=YES`). Zwykłe serie MR z reguły nie mają danych wpisanych w obraz — przy nowym źródle danych warto przejrzeć kilka obrazów.

## Dla programisty

```bash
poetry install --no-root            # rdzeń + testy (Linux/macOS/Windows, bez GUI)
poetry run pytest -s                # testy na syntetycznych DICOM-ach, drukuje pokrycie PS3.15
poetry install --no-root --with gui,build   # GUI (Gooey/wxPython) i PyInstaller — Windows
poetry run pyinstaller --onefile --name DICOM-Anonymizer --collect-data gooey --hidden-import six --hidden-import dicom_anonymizer.gui anonymize_dicom.py
```

Układ: `dicom_anonymizer/core.py` (reguły dla jednego zbioru danych), `process.py` (katalogi, klucz, pliki poufne),
`cli.py`, `gui.py` (Gooey, opcjonalny), `text.py` (biała lista słów w opisach), `ps315_table.py` (generowane).
CI (`.github/workflows/ci.yml`): testy Linux + Windows, potem build exe z `poetry.lock` i test exe na syntetycznym zbiorze.
Testy używają wyłącznie danych syntetycznych (`tests/synthetic.py`); prawdziwych danych pacjentów nie dodawaj do repo.
