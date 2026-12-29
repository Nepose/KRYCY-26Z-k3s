# Tetragon (K.8)

Tetragon działa obok Falco, na tych samych czterech scenariuszach, żeby porównać, co widzi każde z narzędzi.
Wyniki porównania: [docs/falco-vs-tetragon.md](../../docs/falco-vs-tetragon.md).

> **Status: pilotaż 2026-12-28.** Wszystkie 4 polityki są `enabled` na obu węzłach labu i w przebiegu
> pilotażowym zgłosiły zdarzenia z każdego scenariusza (szczegóły niżej). Porównanie z Falco wypełni pomiar
> końcowy ([protokół](../../docs/experiment-protocol.md)).

## Instalacja

```bash
detection/tetragon/install.sh              # instalacja albo aktualizacja, potem polityki z policies/
detection/tetragon/install.sh --uninstall  # usuwa Tetragona, CRD i wszystkie polityki
```

- Chart `tetragon` z `https://helm.cilium.io`, wersja `TETRAGON_CHART_VERSION` z [infra/versions.env](../../infra/versions.env), namespace `tetragon`.
- Wymagania: jądro z BTF (jest w Ubuntu 24.04). Obrazy są dostępne dla arm64 i amd64.
- Skrypt kończy się błędem, jeśli na którymś węźle polityka nie jest w stanie `enabled`. Samo `kubectl apply` tego nie wykrywa.
- Agent używa sieci hosta i zajmuje na węźle porty 2112 (metryki) i 6789 (health).
- Po odinstalowaniu log `/var/log/tetragon/` zostaje na węzłach.

## Co obserwują polityki

Bez żadnej polityki Tetragon zapisuje każde uruchomienie i zakończenie procesu (`process_exec`, `process_exit`),
z argumentami, podem i rodzicem. Polityki dodają zdarzenia `process_kprobe`:

| Polityka | Scenariusz | Sonda w jądrze | Co zgłasza | Odpowiednik w Falco |
|---|---|---|---|---|
| [`krycy-01-namespace-change`](policies/01-namespace-change.yaml) | 1, T1611 | `sys_setns` | zmianę przestrzeni nazw przez proces w kontenerze, dowolnym programem | `KRYCY Ucieczka z kontenera przez nsenter` (po nazwie i argumentach) |
| [`krycy-02-sa-token-read`](policies/02-sa-token-read.yaml) | 2, T1528 | `fd_install` | udane otwarcie `…/serviceaccount/…/token`, dowolnym programem | `KRYCY Odczyt tokenu ServiceAccount…` (tylko narzędzia powłoki) |
| [`krycy-03-cryptominer`](policies/03-cryptominer.yaml) | 3, T1496 | `tcp_connect` | próbę połączenia TCP na port stratum, także na adres prywatny i ClusterIP | `KRYCY Połączenie na port stratum…` |
| (ta sama) | 3, T1496 | `security_bprm_check` | uruchomienie programu z `/tmp`, `/var/tmp`, `/dev/shm` | domyślna `Drop and execute new binary in container` |
| [`krycy-04-proc-environ-read`](policies/04-proc-environ-read.yaml) | 4, T1552.001 | `fd_install` | udane otwarcie `/proc/<pid>/environ`, także z węzła | `KRYCY Odczyt zmiennych środowiskowych…` (tylko kontenery i narzędzia powłoki) |

Wszystkie te polityki tylko obserwują. Jedyny przykład blokowania,
[enforcement-example/sigkill-setns.yaml](enforcement-example/sigkill-setns.yaml), trzeba nałożyć ręcznie;
działa wyłącznie w namespace `krycy-enforcement-test`.

### Filtry, czyli czego nie zobaczymy

| Gdzie | Co odpada |
|---|---|
| eksport JSON ([values.yaml](values.yaml)) | sondy kubeletu oraz start i koniec procesów **hosta**. Trafienia polityk zostają także dla procesów hosta. Domyślny filtr chartu ukrywał wszystkie zdarzenia hosta, a pusty filtr dawał ~76 MB w kilka minut na agencie (patrz niżej) |
| polityka 01 | procesy, które już są w przestrzeni montowania hosta |
| polityka 02 | pliki inne niż `token` w katalogu service account; token czytany ze ścieżki węzła `/var/lib/kubelet/pods/…` |
| polityka 03 | porty spoza listy z reguły Falco; programy uruchamiane spoza trzech katalogów tymczasowych (zostaje po nich `process_exec`) |
| polityka 04 | pliki o nazwie innej niż `environ` |

Szum, którego nie usuwamy: aplikacje czytające własny token (coredns, metrics-server…), `runc` przy
`kubectl exec`, być może Falco przeglądające `/proc` przy starcie.

> **Dane wrażliwe.** `process_exec` zapisuje pełne argumenty poleceń. W scenariuszu 2 trafi tam nagłówek
> `Authorization: Bearer …` z tokenem. Zdarzeń nie wolno commitować (jak całego `evidence/`).

## Czytanie zdarzeń

```bash
export KUBECONFIG=$PWD/.kube/config

# JSON ze wszystkich węzłów. Bez --tail=-1 kubectl z -l pokazuje tylko 10 ostatnich linii.
kubectl -n tetragon logs -l app.kubernetes.io/name=tetragon -c export-stdout --tail=-1 > /tmp/tetragon.jsonl

# Na żywo, skrócony widok. Agent widzi tylko swój węzeł, więc wybierz poda z węzła scenariusza.
kubectl -n tetragon get pods -o wide
kubectl -n tetragon exec -it <pod tetragon> -c tetragon -- tetra getevents -o compact --namespace dev

# Stan polityk i liczniki zdarzeń (NPOST)
kubectl -n tetragon exec <pod tetragon> -c tetragon -- tetra tracingpolicy list
```

`kubectl logs` pokazuje tylko bieżący plik logu kontenera. Pełniejsza historia jest na węźle, w
`/var/log/tetragon/` (`tetragon.log` i do 5 starszych kopii po 50 MB).

Zdarzenia polityk (wymaga `jq`):

```bash
jq -c 'select(.process_kprobe.policy_name // "" | startswith("krycy-")) | .process_kprobe
       | {policy_name, function_name, pod: .process.pod.name, binary: .process.binary, args}' /tmp/tetragon.jsonl
```

Co działo się po ucieczce (scenariusz 1): procesy przypisane do poda, ale działające w przestrzeni montowania hosta:

```bash
jq -c 'select(.process_exec.process | .pod.name == "privesc" and .ns.mnt.is_host == true)
       | .process_exec | {pod: .process.pod.name, binary: .process.binary, arguments: .process.arguments,
                          parent: .parent.binary, ancestors: [.ancestors[]?.binary]}' /tmp/tetragon.jsonl
```

Tetragon przypisuje proces do poda po jego cgroup. `nsenter` jej nie zmienia, więc powiązanie przetrwało
ucieczkę: w pilotażu polecenia po ucieczce (`hostname`, `id`, `head -n1 /etc/shadow`, odczyt tokenu k3s, marker)
mają `pod=privesc` i `ns.mnt.is_host=true`. Zniknęłoby, gdyby atakujący przeniósł się do innej cgroup
(np. przez `systemd-run`) — tego wariantu nie sprawdzaliśmy.

## Pilotaż 2026-12-28: co zadziałało i ile to kosztuje

Obserwacje z jednego przebiegu czterech scenariuszy (faza B, Falco i Tetragon jednocześnie):

| Scenariusz | Zdarzenia polityk |
|---|---|
| 1 | 5 × `setns` z `nsenter` (ipc, uts, net, pid, mnt), potem `process_exec` każdego polecenia na hoście |
| 2 | `fd_install` tokenu przez `cat` (ścieżka po rozwiązaniu dowiązań: `…/serviceaccount/..<data>/token`), potem `wget` z tokenem w argumentach |
| 3 | `security_bprm_check` dla `/tmp/kdevtmpfsi`, `tcp_connect` do ClusterIP puli na port 3333 (adres sprzed DNAT) |
| 4 | `fd_install` `/proc/1/environ` w obu podach |

- **Szum polityki 02:** metrics-server, traefik i coredns czytają własne tokeny co ~10 s. Reguła Falco
  ogranicza się do narzędzi powłoki, polityka nie: to różnica reguł, nie narzędzi.
- **Wolumen przy pustym filtrze:** 96% to start i koniec procesów hosta (`runc`, `containerd-shim` i sam triage:
  `node-collect.sh` uruchamia ~1000 krótkich procesów). Kubelet rotował log kontenera `export-stdout` co ~90 s,
  więc zdarzenia scenariuszy wypadały z `kubectl logs`. Stąd filtr eksportu i zbieranie z plików węzła w triage.
- **Wolumen po filtrze:** plik eksportu na agencie rósł ~2,2 MB w 6 min przebiegu czterech scenariuszy
  (wcześniej ~76 MB w podobnym czasie).
- **Pamięć:** ~130 MiB na węzeł (Falco ~58 MiB).

## Zbieranie do paczki dowodów

`triage.sh` czyta plik eksportu Tetragona z dysku węzła (`/var/log/tetragon/`, bieżący i rotowane) i zapisuje
`50-telemetry/tetragon-<węzeł>.jsonl.gz`: zdarzenia procesów z namespace'u celu i wszystkie trafienia polityk.
Ten plik, w odróżnieniu od `kubectl logs -c export-stdout`, przeżywa wymianę poda Tetragona (np. `helm upgrade`).
`triage/timeline.py` pokazuje zdarzenia na osobnym torze.
