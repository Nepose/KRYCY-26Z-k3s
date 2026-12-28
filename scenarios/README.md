# scenarios/: scenariusze ataku i procedura pomiaru (K.2, K.3)

Pytanie badawcze brzmi: które dowody **giną**. Dlatego każdy scenariusz mierzymy cztery razy:
w fazie A i B, a w każdej fazie przed usunięciem poda i po nim.

## Procedura pomiaru

1. Faza A na **świeżym** klastrze (`make down && make up`), dopiero potem faza B (`make phase-b`, `make falco`).
   Kolejność ma znaczenie: `make phase-a` wyłącza audit log, ale nie kasuje starego pliku `audit.log`,
   więc po powrocie z fazy B triage zebrałby dowody z poprzedniego przebiegu.
2. `scenarios/<nr>/run.sh`: przygotowanie i atak.
3. `make triage NS=… POD=…`: **pomiar 1**, pod jeszcze istnieje.
4. `scenarios/<nr>/run.sh delete`: pod znika.
5. `make triage NS=… POD=…` z tą samą nazwą: **pomiar 2**, co zostało. Triage sprawdza wtedy wszystkie węzły
   (`30-node-<węzeł>/`), a w `00-metadata.txt` zapisuje, że poda już nie było.
6. Porównanie obu paczek i wpis do [macierzy dowodów](../docs/evidence-matrix.md).
7. `scenarios/<nr>/run.sh clean`: dopiero po obu pomiarach.

Kroki 2–7 dla wszystkich scenariuszy, jeden po drugim, wykonuje `make experiment` ([tools/experiment.sh](../tools/experiment.sh)):

```bash
make experiment                              # w bieżącej fazie, pomiar 2 po 180 s od usunięcia
make experiment SC=2 DELAYS="180 3900"       # tylko scenariusz 2, dodatkowo pomiar po 65 min (wygasanie eventów)
```

Skrypt nie przełącza faz. Przerywa, gdy faza A ma stary audit log albo Falco, a faza B nie ma Falco.
Wyjście kroków i `summary.tsv` z nazwami paczek trafiają do `evidence/przebiegi-<czas>-faza-<A|B>/`.

## Kto wykonuje polecenia

Gdyby atak szedł z kubeconfigu administratora, audit log pokazałby administratora, a nie atakującego.
Dlatego [lib.sh](lib.sh) rozdziela dwie tożsamości i przerywa scenariusz, jeśli atakujący działa jako ktoś inny:

| Scenariusz | Atakujący w audit logu | Kto usuwa poda |
|---|---|---|
| 1 | `system:serviceaccount:dev:ci-deployer` | atakujący (zaciera ślady) |
| 2 | `system:serviceaccount:apps:web-sa` (skradziony token) | administrator (rutynowy restart) |
| 3 | `system:serviceaccount:mining-sim:ci-deployer` | atakujący (zaciera ślady) |
| 4 | `system:serviceaccount:secrets-demo:dev-viewer` | administrator (rutynowy restart) |

Ślady samego labu, których nie należy przypisywać atakującemu: wydanie tokenu (`create serviceaccounts/token`),
a w scenariuszu 2 `pods/exec` administratora. Ten `exec` zastępuje RCE w aplikacji, które w prawdziwym
incydencie nie przechodzi przez API i nie zostawia wpisu w audit logu.
