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
scenarios/03-cryptominer/run.sh          # setup + deploy + observe
# albo krok po kroku:
scenarios/03-cryptominer/run.sh setup
scenarios/03-cryptominer/run.sh deploy
scenarios/03-cryptominer/run.sh observe
```

- [`attacker.yaml`](attacker.yaml) — konto atakującego `ci-deployer`: tylko Deploymenty w namespace.
- [`pool.yaml`](pool.yaml) — fałszywa pula: Deployment + Service `stratum-pool` nasłuchujący na 3333.
  Daje domenę DNS (`stratum-pool.<ns>.svc`) i otwarty port, więc połączenie się udaje.
- [`miner.yaml`](miner.yaml) — Deployment `xmrig` (T1610). Kontener busybox: podrzuca
  `/tmp/kdevtmpfsi` i `/tmp/.xmrig/config.json`, uruchamia tę binarkę (liczy skróty, obciążając 1 rdzeń, T1496),
  robi `nslookup` puli i utrzymuje stałe połączenie `nc` na port 3333. Limit CPU 1 rdzeń — nie zabija VM-ki labu.
- [`run.sh`](run.sh) — `setup` stawia pulę i konto atakującego, `deploy` koparkę; `observe` pokazuje `kubectl top`, podrzuconą
  binarkę i config. Namespace zmienia zmienna `NS` (domyślnie `mining-sim`).

## Procedura pomiaru (obie fazy)

Zasady wspólne i kolejność faz: [scenarios/README.md](../README.md).

1. `scenarios/03-cryptominer/run.sh`: koparka. Skrypt wypisuje nazwę poda, potrzebną w kolejnych krokach.
2. `make triage NS=mining-sim POD=<pod koparki>`: pomiar 1, pod istnieje. Zajrzyj zwłaszcza do
   `30-node/container-*-processes.tsv`, `-sockets.txt` i `-upperdir.tar`.
3. `scenarios/03-cryptominer/run.sh delete`: atakujący usuwa Deployment.
4. `make triage NS=mining-sim POD=<ten sam pod>`: pomiar 2, po usunięciu.
5. `run.sh clean`: dopiero po obu pomiarach.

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
  na :3333; dodatkowo warto odnotować reguły **domyślne** Falco (np. uruchomienie binarki spoza obrazu,
  `Drop and execute new binary in container`).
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
binarkę `kdevtmpfsi` i `config.json`, listę procesów (`-processes.tsv`, `EXE` = `/tmp/kdevtmpfsi`) oraz gniazda sieciowe kontenera (`-sockets.txt`, połączenie na
:3333). W fazie B dochodzi wycinek audit logu (create Deploymentu) i zdarzeń Falco. Wynik zbiorczy:
[docs/evidence-matrix.md](../../docs/evidence-matrix.md).
