# Scenariusz 3: kryptokoparka

| | |
|---|---|
| Wymagania | K.2, K.3 |
| ATT&CK for Containers | T1496 Resource Hijacking, T1610 Deploy Container |
| Punkt startowy atakującego | przejęty token / konto z prawem tworzenia Deploymentów (np. po scenariuszu 2) |
| Status | ☑ wykonanie (skrypt) ☑ faza A ☑ faza B ☑ wpis w macierzy dowodów (pomiar końcowy) |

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

Źródło: pomiar końcowy `evidence/koncowy-20261228T225139Z/` (commit `14e5728`). Zestawienie wszystkich scenariuszy: [docs/evidence-matrix.md](../../docs/evidence-matrix.md).

### Faza A (domyślny k3s)
- **Przed usunięciem** (`20261228T225714Z_mining-sim_xmrig-7dff659fcd-gwkk6`): log koparki (81 B), proces `/tmp/kdevtmpfsi`
  (nazwa `sha256sum /dev/zero`), `nc stratum-pool 3333` z połączeniem `ESTAB` na ClusterIP:3333, w warstwie FS binarka (1 119 808 B)
  i `config.json`. Kto wdrożył koparkę: **brak**.
- **Po usunięciu** (`20261228T230047Z_…gwkk6`): binarka, log, procesy i połączenie zniknęły. Zostało 6 eventów (ReplicaSet
  `SuccessfulCreate`, `Killing`) i linie journala.
- `kubectl top` w kroku ataku nie miał jeszcze próbki dla nowego poda, więc obciążenia CPU pomiar nie zawiera (pilotaż: 995m).

### Faza B (forensic readiness)
- **Przed usunięciem** (`20261229T001753Z_…cmb97`): to samo co w fazie A oraz:
  - **audit log**: `create deployments xmrig` (RequestResponse) i późniejsze `delete` przez `system:serviceaccount:mining-sim:ci-deployer`;
  - **Falco**: `Drop and execute new binary in container` (Critical) i `KRYCY Połączenie na port stratum (kryptokoparka)`;
  - **Tetragon**: `security_bprm_check` dla `/tmp/kdevtmpfsi` i `tcp_connect` na :3333;
  - **logi poza węzłem**: linia „koparka (SYMULACJA) start, pula stratum-pool:3333”.
- **Po usunięciu** (`20261229T002126Z_…cmb97`): audit log, Falco, Tetragon i log z odbiornika (`central-containers.jsonl`, 707 B,
  łańcuch sum bez błędów). **Samej binarki już nie ma** — zostaje jej ścieżka w zdarzeniach.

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
