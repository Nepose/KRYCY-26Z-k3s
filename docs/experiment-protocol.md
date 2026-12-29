# Protokół pomiaru końcowego (K.2, K.3, K.8)

Pomiar odpowiada na pytanie badawcze: **które dowody incydentu giną bez wcześniejszej konfiguracji i co je zachowuje**.
Przebiegi z 2026-12-28 były pilotażem: wykryły błędy (reguła stratum, triage, opisy scenariuszy) i posłużyły do poprawek.
[Macierz dowodów](evidence-matrix.md) wypełniamy wyłącznie z pomiaru końcowego.

## Uruchomienie

```bash
tools/final-experiment.sh --plan      # kroki, parametry, szacowany czas (około 3 h); niczego nie zmienia
tools/final-experiment.sh --rebuild   # pełny przebieg; usuwa i odtwarza VM-ki k3s-server i k3s-agent-1
```

Skrypt przerywa, gdy kod labu (`infra`, `detection`, `scenarios`, `triage`, `tools`, `tests`, `Makefile`) ma
niezacommitowane zmiany: wynik musi odpowiadać konkretnemu commitowi, który zapisuje w `00-przebieg.txt`.

## Przebieg i uzasadnienie

| Krok | Co | Dlaczego |
|---|---|---|
| 1 | `make down`, `make up` | Faza A musi startować bez audit logu i bez śladów wcześniejszych przebiegów. `make phase-a` nie kasuje starego `audit.log`. |
| 2 | Faza A: scenariusze 2, 3, 4, potem 1 | Domyślny k3s: co zostaje „samo z siebie”. |
| 3 | `make phase-b`, `falco`, `central-log`, `tetragon`, `test` | Konfiguracja forensic readiness (K.5) i drugie narzędzie telemetrii do porównania (K.8). `make test` potwierdza, że audit log i Falco działają, zanim zaczniemy mierzyć. |
| 4 | Faza B: jak w kroku 2 | Te same ataki, ta sama procedura, inna konfiguracja: różnica to wynik badania. |
| 5 | Zasoby, wolumen audit logu, `collector.py verify` | Koszt konfiguracji (K.5, K.8) i integralność logów zebranych poza węzłami. |

W każdej fazie scenariusze idą **pojedynczo**: atak, pomiar, usunięcie poda, pomiar, sprzątanie
([tools/experiment.sh](../tools/experiment.sh)). Następny scenariusz zaczyna się dopiero po sprzątnięciu poprzedniego,
więc np. marker z hosta po scenariuszu 1 nie trafia do paczek innych scenariuszy.

### Pomiary w każdym scenariuszu

| Pomiar | Kiedy | Co sprawdza |
|---|---|---|
| przed | 25 s po ataku, pod istnieje | pełny obraz: logi, spec, procesy, gniazda, FS kontenera |
| po 180 s | 3 min po usunięciu poda | co zostaje zaraz po zatarciu śladów |
| po 3900 s (tylko scenariusz 1) | 65 min po usunięciu poda | wygasanie: eventy żyją 1 h w fazie A i 24 h w fazie B; sprzątanie katalogu logów poda na węźle |

Długi pomiar jest w jednym scenariuszu, bo czas życia eventów to ustawienie całego klastra, a nie scenariusza.
Idzie na końcu fazy, żeby nie wstrzymywał pozostałych.

## Co powstaje

`evidence/koncowy-<czas UTC>/` (poza gitem):

| Ścieżka | Zawartość |
|---|---|
| `00-przebieg.txt` | commit, parametry, wersje narzędzi, czas każdego kroku |
| `faza-<A\|B>-sc<nr>/summary.tsv` | każdy krok: czas, kod wyjścia, nazwa paczki dowodów |
| `faza-<A\|B>-sc<nr>/*.log` | pełne wyjście ataku, triage, usunięcia i sprzątania |
| `central/` | logi kontenerów, audit log i journal wysłane z węzłów w fazie B, z rejestrem sum |
| `faza-B-zasoby.txt` | CPU/RAM komponentów, wolumen audit logu na godzinę, ostatnie ogniwo łańcucha sum |

Paczki triage leżą obok, w `evidence/<czas>_<namespace>_<pod>/` i `.tar.gz` z sumą SHA-256.
Kroki klastra (`up`, `phase-b`, `falco`, …) nagrywa `make rec` do [docs/logs/](logs/).

## Jak wpisywać wyniki

- Każda komórka [macierzy dowodów](evidence-matrix.md) podaje nazwę paczki albo logu, z którego pochodzi.
- Wpisujemy tylko to, co jest w paczce. Oczekiwania, których pomiar nie potwierdził, opisujemy jako niepotwierdzone.
- Oś czasu incydentu: `triage/timeline.py <paczka> --format svg -o <plik>` (do raportu: `--user`, `--since`, żeby rysunek był czytelny).

## Ograniczenia

- **Jeden przebieg**, bez powtórzeń: czasy i wolumeny są pojedynczym pomiarem, nie średnią.
- **Lab**: 2 węzły, sieć host-only, pula koparki w klastrze. Prawdziwa koparka łączyłaby się na zewnątrz.
- **Falco i Tetragon działają jednocześnie** na tych samych węzłach: zmierzony narzut dotyczy obu naraz,
  a CPU i RAM każdego z nich podaje osobno `kubectl top pods`.
- **Scenariusz 2**: `kubectl exec` administratora zastępuje RCE w aplikacji, a więc w audit logu jest wpis, którego
  prawdziwy atak by nie zostawił. Scenariusz 4: pody usuwa administrator (rutynowy restart), nie atakujący.
- Pomiar „po” jest 3 min i 65 min po usunięciu; zjawisk wolniejszych (rotacja logów, sprzątanie obrazów) nie mierzymy.

## Bezpieczeństwo

- Skrypt usuwa tylko VM-ki `k3s-server` i `k3s-agent-1` (`infra/down.sh`); innych VM-ek nie dotyka.
- Paczki, logi centralne i telemetria zawierają tokeny ServiceAccount i sekrety demo (scenariusze 2 i 4):
  katalog `evidence/` jest poza gitem, a paczki mają prawa 0700/0600. Do raportu idą tylko wycinki bez tokenów.
