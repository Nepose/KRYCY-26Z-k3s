# Falco vs Tetragon (K.8, nice-to-have)

Oba narzędzia działają jednocześnie na tych samych węzłach i widzą te same cztery scenariusze (faza B).
Konfiguracja: [detection/falco/](../detection/falco/), [detection/tetragon/](../detection/tetragon/).
Reguły Falco i polityki Tetragona celują w te same zachowania ([mapowanie](../detection/tetragon/README.md#co-obserwują-polityki)),
więc różnice w wynikach to w większości różnice narzędzi. Tam, gdzie reguła i polityka różnią się zakresem
(polityki 02 i 04 nie filtrują procesu), zaznaczamy to wprost.

## Z dokumentacji (nie mierzone)

| Kryterium | Falco 0.45 | Tetragon 1.8 |
|---|---|---|
| Mechanizm | sterownik jądra (tu: modern eBPF) przekazuje zdarzenia syscalli do silnika reguł w przestrzeni użytkownika | programy eBPF na kprobe, tracepointach, LSM i uprobe; filtrowanie wewnątrz jądra |
| Bez własnych reguł | zestaw reguł domyślnych (np. `Drop and execute new binary in container`) | tylko start i koniec procesów; resztę trzeba opisać w `TracingPolicy` |
| Blokowanie | nie blokuje; reakcja to osobny projekt (Falco Talon) | wbudowane: zmiana wartości zwracanej albo sygnał (np. SIGKILL) |
| Format | alert na trafienie reguły, JSON z `output_fields`, priorytet | strumień zdarzeń JSON (plik, stdout, gRPC, `tetra`), bez priorytetu |
| Kontekst Kubernetes | `k8s.pod.name`, `k8s.ns.name` z gniazda runtime'u kontenerów | pod, namespace, etykiety, obraz z API Kubernetesa; polityki można zawęzić do namespace'u i etykiet |
| Przodkowie procesu | `proc.pname`, `proc.aname[n]`, jeśli reguła je wypisze | rodzic w każdym zdarzeniu, pełny łańcuch przodków po włączeniu (`processAncestors`) |

Źródła: falco.org/docs (event-sources/kernel, default-rules, supported-fields, outputs/formatting),
docs.falco-talon.org, tetragon.io/docs (overview, tracing-policy/hooks, enforcement, events, k8s-filtering, helm-chart),
dokumentacja czytana z tagu v1.8.0 repozytorium cilium/tetragon.

## Z pilotażu (2026-12-28, jeden przebieg)

| Scenariusz | Falco | Tetragon |
|---|---|---|
| 1. Ucieczka (nsenter) | `KRYCY Ucieczka … nsenter` (4 alerty), domyślna `Read sensitive file untrusted` (`/etc/shadow`); oba z `pod=privesc` | 5 × `setns` (każda przestrzeń osobno) i `process_exec` **każdego** polecenia po ucieczce, z `pod=privesc` i znacznikiem przestrzeni montowania hosta |
| 2. Token SA | `KRYCY Odczyt tokenu …` (`cat`), domyślna `Contact K8S API Server From Container` | `fd_install` tokenu (ścieżka po rozwiązaniu dowiązań), pełna sekwencja poleceń (`cat`, `wget` …) |
| 3. Koparka | domyślna `Drop and execute new binary in container`; `KRYCY Połączenie na port stratum` po poprawce reguły | `security_bprm_check` dla `/tmp/kdevtmpfsi`, `tcp_connect` do ClusterIP:3333 |
| 4. Sekrety w env | `KRYCY Odczyt zmiennych środowiskowych …` w obu podach | `fd_install` `/proc/1/environ` w obu podach |
| Utworzenie poda privileged | nic | nic (to zdarzenie API: widać je tylko w audit logu) |
| Szum | prawie brak (reguły filtrują narzędzia powłoki) | polityka 02: tokeny czytane co ~10 s przez metrics-server, traefik, coredns |
| Sekrety w telemetrii | `proc.cmdline` z tokenem Bearer (scenariusz 2) | argumenty `process_exec` z tym samym tokenem |
| Pamięć na węzeł | ~58 MiB | ~130 MiB |
| Wolumen | małe: tylko trafienia reguł | bez filtra ~76 MB w kilka minut na agencie (96% to procesy hosta); po filtrze: wynik pomiaru końcowego |

Pilotaż posłużył do poprawek (filtr eksportu Tetragona, zbieranie z dysku węzła).

## Z pomiaru końcowego (2026-12-29, `evidence/koncowy-20261228T225139Z/`, commit `14e5728`)

Paczki „po” usunięciu poda (180 s); obie telemetrie były w nich w całości, mimo że poda już nie było.
Tetragon: zdarzenia z namespace'u scenariusza; Falco: alerty z pełnego logu obu węzłów (`20261229T013154Z_dev_privesc`).

| Scenariusz (paczka) | Falco | Tetragon |
|---|---|---|
| 1. Ucieczka (`20261229T002954Z_dev_privesc`) | 4 × `KRYCY Ucieczka … nsenter` (Critical), `Read sensitive file untrusted` (`head -n1 /etc/shadow`) | 5 × `setns`; 11 × `process_exec`, z czego polecenia po ucieczce (`sh`, `hostname`, `id`, `cat`, `head`, `date`, `ls`) ze znacznikiem przestrzeni montowania hosta; wszystkie z `pod=privesc` |
| 2. Token SA (`20261229T001720Z_apps_webapp`) | `KRYCY Odczyt tokenu …` (`cat`), 3 × `Contact K8S API Server From Container` (`wget`) | 1 × `fd_install` tokenu; 14 × `process_exec` (`cat`, `wget` × 3, `tr`, `grep` …) |
| 3. Koparka (`20261229T002126Z_…cmb97`) | `Drop and execute new binary in container` (Critical), `KRYCY Połączenie na port stratum` | `security_bprm_check` `/tmp/kdevtmpfsi`, `tcp_connect` na :3333; 14 × `process_exec` (koparka i pula) |
| 4. Sekrety w env (`20261229T002612Z_…env-plain`) | `KRYCY Odczyt zmiennych środowiskowych …` w obu podach | 2 × `fd_install` `/proc/1/environ` (oba pody); `env`, `cat`, `tr`, `grep` |
| Utworzenie poda privileged | nic | nic |
| Sekrety w telemetrii | pełny token Bearer (1150 znaków) w `proc.cmdline` 3 alertów `Contact K8S API Server` | ten sam token w argumentach 4 × `process_exec` `wget` |
| Szum polityk | brak alertów spoza scenariuszy (poza testem `make test`) | polityka 02: 369 odczytów tokenów przez pody `kube-system` i 66 przez procesy hosta w 80 min fazy B |
| CPU / RAM na węzeł (`faza-B-zasoby.txt`) | 8m, 59–60 MiB | 2–4m, 100 MiB |
| Wolumen | alerty w logu poda (kilkadziesiąt KB) | plik eksportu po filtrze: 2,5 MB (serwer), 4,1 MB (agent) w 80 min |

## Wnioski (potwierdzone pomiarem końcowym)

- **Falco mówi „co jest podejrzane”, Tetragon „co się wydarzyło”.** Falco daje mało alertów z priorytetem;
  Tetragon pełny ślad procesów, z którego da się odtworzyć polecenia atakującego, ale wymaga filtrowania
  i analizy po fakcie. Dla forensics (K.5) cenniejszy jest ślad; dla wykrywania na żywo — alerty.
- **Żadne z narzędzi nie widzi operacji API** (utworzenie uprzywilejowanego poda, odczyt sekretu przez API).
  To zakres audit logu: telemetria runtime go nie zastępuje.
- **Obie telemetrie same są wrażliwe**: zawierają tokeny i sekrety z linii poleceń.
