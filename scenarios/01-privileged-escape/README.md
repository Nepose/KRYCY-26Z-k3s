# Scenariusz 1: ucieczka z kontenera przez privileged pod

| | |
|---|---|
| Wymagania | K.2, K.3 |
| ATT&CK for Containers | T1610 Deploy Container, T1611 Escape to Host |
| Punkt startowy atakującego | konto z prawem `create pods` w namespace `dev` (np. po RCE w aplikacji CI albo z wykradzionego, zbyt szerokiego konta) |
| Status | ☑ wykonanie (skrypt) ☑ faza A ☑ faza B ☑ wpis w macierzy dowodów (pomiar końcowy) |

## Wykonanie

```bash
export KUBECONFIG=$PWD/.kube/config
scenarios/01-privileged-escape/run.sh            # setup + deploy + escape
# albo krok po kroku:
scenarios/01-privileged-escape/run.sh setup
scenarios/01-privileged-escape/run.sh deploy
scenarios/01-privileged-escape/run.sh escape
```

- [`attacker.yaml`](attacker.yaml) — konto atakującego `ci-deployer`: tylko pody w namespace `dev`.
- [`pod.yaml`](pod.yaml) — pod z `securityContext.privileged: true` i `hostPID: true` w namespace `dev`.
- [`run.sh`](run.sh) — z wnętrza poda: `nsenter --target 1 --mount --uts --ipc --net --pid -- …`,
  następnie na hoście odczyt `/etc/shadow`, `/etc/machine-id`, tokenu k3s (jeśli to węzeł-serwer)
  i zapis markera persystencji `/krycy-pwned-scenariusz1`.

Namespace i nazwę poda można zmienić zmiennymi `NS` i `POD`.

## Procedura pomiaru (obie fazy)

Zasady wspólne i kolejność faz: [scenarios/README.md](../README.md).

1. `scenarios/01-privileged-escape/run.sh`: atak.
2. `make triage NS=dev POD=privesc`: pomiar 1, pod istnieje.
3. `scenarios/01-privileged-escape/run.sh delete`: atakujący usuwa poda.
4. `make triage NS=dev POD=privesc`: pomiar 2, po usunięciu.
5. `run.sh clean`: usuwa namespace i marker z węzłów, dopiero po obu pomiarach. Bez tego `setup` odmówi
   kolejnego przebiegu, bo stary marker udawałby nowy dowód.

## Obserwacje

Źródło: pomiar końcowy `evidence/koncowy-20261228T225139Z/` (commit `14e5728`). Zestawienie wszystkich scenariuszy: [docs/evidence-matrix.md](../../docs/evidence-matrix.md).

### Faza A (domyślny k3s)
- **Przed usunięciem** (`20261228T230607Z_dev_privesc`): spec poda z `privileged` i `hostPID`, kontener działa, marker
  `/krycy-pwned-scenariusz1` w `host-recent-files.tsv` na `k3s-agent-1`, 4 eventy. Nic nie mówi, kto utworzył poda ani co wykonał.
- **180 s po usunięciu** (`20261228T230910Z_dev_privesc`): spec, kontener i katalog logów zniknęły. Zostało 5 eventów
  (pod istniał na `k3s-agent-1`, obraz `busybox:1.37`, `Killing`), 2 linie journala kubeleta i marker.
- **65 min po usunięciu** (`20261229T001110Z_dev_privesc`): **eventy wygasły** (TTL 1 h). Zostały tylko marker (mtime 23:05:42)
  i linia journala `Observed pod startup duration pod="dev/privesc"`. Że pod był uprzywilejowany, nie wynika już z niczego.

### Faza B (forensic readiness)
- **Przed i po usunięciu** (`20261229T002650Z_dev_privesc`, `20261229T002954Z_dev_privesc`):
  - **audit log**: `create pods privesc` przez `system:serviceaccount:dev:ci-deployer` z `192.168.64.1`, `hostPID=true`,
    `privileged=true`, z RoleBindingiem, który na to pozwolił; `pods/exec` z całym poleceniem `nsenter --target 1 …` w `requestURI`;
    `delete pods` przez tego samego atakującego;
  - **Falco**: 4 × `KRYCY Ucieczka z kontenera przez nsenter` (Critical) i `Read sensitive file untrusted` (`head -n1 /etc/shadow`),
    z `pod=privesc`;
  - **Tetragon**: 5 × `setns` i uruchomienia `sh`, `hostname`, `id`, `cat /etc/machine-id`, `head -n1 /etc/shadow`, `date`, `ls`
    ze znacznikiem przestrzeni montowania hosta i `pod=privesc`.
- **65 min po usunięciu** (`20261229T013154Z_dev_privesc`): wszystko powyżej i 5 eventów (TTL 24 h).
- Reguła domyślna `Launch Privileged Container` nie zadziałała; utworzenie poda widać tylko w audit logu.

Oś czasu obu faz: [rysunek A](../../docs/raport/rys/sc1-A-po-180s.svg), [rysunek B](../../docs/raport/rys/sc1-B-po-180s.svg).

## Luki widoczności
`nsenter` wchodzi w przestrzenie nazw hosta, ale **nie zmienia cgroup**, a Falco przypisuje zdarzenie
do poda właśnie po cgroup. Dlatego — wbrew pierwotnej hipotezie — zdarzenia tuż po ucieczce nadal mają
kontekst poda: w pomiarze końcowym reguły `KRYCY Ucieczka … nsenter` oraz domyślna
`Read sensitive file untrusted` (odczyt `/etc/shadow`) mają `k8s.pod.name=privesc`, `k8s.ns.name=dev`,
a Tetragon oznacza `pod=privesc` także polecenia wykonane już w przestrzeni montowania hosta
(paczka `20261229T002954Z_dev_privesc`; tak samo w pilotażu). Kontekst poda ginie
dopiero, gdy atakujący **opuści cgroup** kontenera — np. `systemd-run` albo nowa jednostka systemd
odłączają proces od cgroup poda i wtedy zdarzenie wygląda jak aktywność hosta (`k8s.pod.name` puste).
To pozostaje do pokazania osobnym wariantem (do zweryfikowania przebiegiem).

Pamięć procesu atakującego nie jest nigdzie utrwalana (patrz X.1, checkpoint). Marker persystencji na
węźle przeżywa usunięcie poda — i to jest pointa: usunięcie poda ≠ usunięcie skutków włamania.
Lista plików zmienionych na węźle pokazuje *co* i *kiedy* się zmieniło, ale nie *kto* to zrobił;
powiązanie z podem daje dopiero oś czasu z audit logu i Falco.

## Metoda zebrania
`make triage NS=dev POD=privesc` zbiera (kolejność ulotności): logi i spec poda, `crictl inspect`,
procesy i połączenia kontenera, zapisywalną warstwę FS, pliki hosta zmienione w ostatnich 24 h
(`host-recent-files.tsv`, tu widać marker), journal k3s, eventy, kontekst RBAC/SA
oraz — w fazie B — wycinek audit logu i zdarzeń Falco z węzła. Wynik zbiorczy:
[docs/evidence-matrix.md](../../docs/evidence-matrix.md).
