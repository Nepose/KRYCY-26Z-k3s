# Scenariusz 3: kryptokoparka

| | |
|---|---|
| Wymagania | K.2, K.3 |
| ATT&CK for Containers | T1496 Resource Hijacking, T1610 Deploy Container |
| Punkt startowy atakującego | przejęty token / konto z prawem tworzenia Deploymentów (np. po scenariuszu 2) |
| Status | ☑ wykonanie (skrypt) ☐ faza A ☐ faza B ☐ wpis w macierzy dowodów |

> **Tylko symulacja.** Nie łączymy się z prawdziwą pulą wydobywczą (względy etyczne i regulaminy
> dostawców). Koparka obciąża CPU, podrzuca binarkę o nazwie typowej dla koparki, wysyła zapytanie
> DNS o domenę puli i łączy się na port stratum (3333) do **lokalnego fałszywego serwera w klastrze**.

## Wykonanie

```bash
export KUBECONFIG=$PWD/.kube/config
scenarios/03-cryptominer/run.sh          # deploy + observe
# albo krok po kroku:
scenarios/03-cryptominer/run.sh deploy
scenarios/03-cryptominer/run.sh observe
```

- [`pool.yaml`](pool.yaml) — fałszywa pula: Deployment + Service `stratum-pool` nasłuchujący na 3333.
  Daje domenę DNS (`stratum-pool.<ns>.svc`) i otwarty port, więc połączenie się udaje.
- [`miner.yaml`](miner.yaml) — Deployment `xmrig` (T1610). Kontener busybox: podrzuca
  `/tmp/kdevtmpfsi` i `/tmp/.xmrig/config.json`, w pętli robi `nslookup` puli, łączy się `nc` na 3333
  i liczy skróty, obciążając 1 rdzeń (T1496). Limit CPU 1 rdzeń — nie zabija VM-ki labu.
- [`run.sh`](run.sh) — `deploy` stawia pulę i koparkę; `observe` pokazuje `kubectl top`, podrzuconą
  binarkę i config. Namespace zmienia zmienna `NS` (domyślnie `mining-sim`).

## Procedura pomiaru (obie fazy)

1. `make phase-a` (lub `phase-b`) i — dla fazy B — `make falco`.
2. `scenarios/03-cryptominer/run.sh` — postaw koparkę.
3. `make triage NS=mining-sim POD=<pod koparki>` — zabezpiecz dowody **przed** usunięciem.
   Nazwę poda poda `observe` albo `kubectl get pod -n mining-sim -l app=xmrig`.
4. Zajrzyj do `evidence/…/` (zwłaszcza `30-node/container-*-upperdir.tar` i `-sockets.txt`) oraz telemetrii.
5. `run.sh clean` — dopiero po triage.

## Obserwacje

### Faza A (domyślny k3s)
TODO (do uzupełnienia po przebiegu na Macu). Pytanie: co zostaje po `kubectl delete deployment`?
Hipoteza: **prawie nic trwałego**. Metryki CPU (metrics-server) to wartości chwilowe — nie są
przechowywane, więc skok obciążenia znika. Logi koparki giną razem z podem. Bez audit logu nie ma
śladu, *kto* utworzył Deployment. Dopóki pod żyje, triage zdejmie podrzuconą binarkę (upperdir)
i otwarte gniazdo na :3333 — ale po usunięciu poda i tego nie ma.

### Faza B (forensic readiness)
TODO (do uzupełnienia po przebiegu na Macu). Oczekiwane:
- **audit log API servera**: `create deployments.apps` (poziom RequestResponse) z pełną specyfikacją
  koparki — dowód „kto i kiedy postawił koparkę” (`user.username`, `sourceIPs`, obraz, komenda).
- **Falco**: reguła `KRYCY Połączenie na port stratum (kryptokoparka)` (T1496, WARNING) na połączenie
  na :3333; dodatkowo warto odnotować reguły **domyślne** Falco (np. nieoczekiwany ruch wychodzący).
- **metrics-server**: `kubectl top pod` pokazuje ~100% jednego rdzenia — ale to obserwacja na żywo,
  nie dowód utrwalony (patrz luki).

## Luki widoczności
- **Metryki nie są dowodem forensycznym.** `kubectl top` / metrics-server trzymają tylko bieżącą
  próbkę; nie ma historii, więc „CPU skoczyło o 02:13” nie da się udowodnić po fakcie bez osobnego
  systemu metryk (Prometheus z retencją) — to rekomendacja do K.5.
- Połączenie na port stratum widać w fazie B przez Falco, ale tylko **gdy trwa**; triage złapie
  gniazdo tylko dla żyjącego poda (`ss` w przestrzeni sieci kontenera).
- Ponieważ pula jest w klastrze, ruch nie wychodzi poza węzeł — realna koparka łączyłaby się na
  zewnątrz, co dodatkowo wyłapałby monitoring sieci/NetFlow (których lab nie ma).

## Metoda zebrania
`make triage` zabiera zapisywalną warstwę FS (`30-node/container-*-upperdir.tar`), czyli podrzuconą
binarkę `kdevtmpfsi` i `config.json`, oraz gniazda sieciowe kontenera (`-sockets.txt`, połączenie na
:3333). W fazie B dochodzi wycinek audit logu (create Deploymentu) i zdarzeń Falco. Wynik zbiorczy:
[docs/evidence-matrix.md](../../docs/evidence-matrix.md).
