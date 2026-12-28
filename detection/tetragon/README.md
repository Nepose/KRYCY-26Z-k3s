# Tetragon (K.8)

Tetragon działa obok Falco, na tych samych czterech scenariuszach, żeby porównać, co widzi każde z narzędzi.
Wyniki porównania: [docs/falco-vs-tetragon.md](../../docs/falco-vs-tetragon.md).

> **Status: jeszcze nie uruchomione na klastrze.** Chart się renderuje, a polityki przechodzą walidację
> schematem CRD z wersji 1.8.0. Nie wiadomo jeszcze, czy jądro labu przyjmie wszystkie sondy ani jakie
> zdarzenia powstaną. Opisy „co obserwuje” wynikają z dokumentacji i kodu, a nie z pomiaru.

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
| [`krycy-04-proc-environ-read`](policies/04-proc-environ-read.yaml) | 4, T1552 | `fd_install` | udane otwarcie `/proc/<pid>/environ`, także z węzła | `KRYCY Odczyt zmiennych środowiskowych…` (tylko kontenery i narzędzia powłoki) |

Wszystkie te polityki tylko obserwują. Jedyny przykład blokowania,
[enforcement-example/sigkill-setns.yaml](enforcement-example/sigkill-setns.yaml), trzeba nałożyć ręcznie;
działa wyłącznie w namespace `krycy-enforcement-test`.

### Filtry, czyli czego nie zobaczymy

| Gdzie | Co odpada |
|---|---|
| eksport JSON ([values.yaml](values.yaml)) | nic. Domyślny filtr chartu (sondy kubeletu, `kube-system`, wszystkie procesy hosta) jest wyłączony, bo ukrywałby zdarzenia hosta |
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

Tetragon przypisuje proces do poda po jego cgroup. `nsenter` jej nie zmienia, więc powiązanie powinno
przetrwać ucieczkę; zniknęłoby, gdyby atakujący przeniósł się do innej cgroup (np. przez `systemd-run`).
To hipoteza do sprawdzenia w labie.
