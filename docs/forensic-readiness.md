# Rekomendowana konfiguracja forensic readiness (K.5)

Konfiguracja klastra k3s, która pozwala zbadać incydent **po** usunięciu poda przez atakującego. Każda rekomendacja
podaje: **co włączyć**, **jaki dowód to zachowuje**, **koszt i ryzyko** oraz **jak to zweryfikować**.
Podstawa: pomiar końcowy z 2026-12-29 (faza A = domyślny k3s, faza B = konfiguracja z tego dokumentu;
[macierz dowodów](evidence-matrix.md), [protokół](experiment-protocol.md)) i ćwiczenie procedury IR
([ir-procedure.md](ir-procedure.md), sekcja „Sprawdzenie na żywym scenariuszu”).

Liczby kosztów pochodzą z labu: 2 węzły (2 vCPU, 4 GiB), cztery scenariusze i triage w czasie pomiaru.
To pojedynczy pomiar, a nie stan spoczynku; w innym klastrze trzeba je zmierzyć od nowa.

## Dlaczego domyślny k3s nie wystarcza

W fazie A, po usunięciu poda, **w żadnym z czterech scenariuszy nic nie wskazywało atakującego ani jego poleceń**.
Zostały eventy (gdzie działał pod, jaki obraz), kilka linii journala kubeletu i skutki na hoście (plik-znacznik
w scenariuszu 1). Po 65 minutach od usunięcia poda scenariusza 1 eventów już nie było (domyślny TTL to 1 h), więc nic
nie mówiło, że pod był uprzywilejowany. k3s domyślnie nie zapisuje audit logu API servera.

W fazie B każde z czterech zdarzeń dało się przypisać tożsamości atakującego, a dowody przeżyły usunięcie poda
i, w scenariuszu 1, upływ 65 minut. Szczegóły: [macierz dowodów](evidence-matrix.md).

## Rekomendacje w skrócie

| # | Rekomendacja | Zachowuje | Koszt zmierzony w labie | W labie |
|---|---|---|---|---|
| R1 | Audit log API servera z polityką warstwową | kto, co, kiedy, skąd, dlaczego się udało | ~6985 KiB/h, ~6311 zdarzeń/h | ✅ faza B |
| R2 | Sekrety tylko przez `secretKeyRef` / wolumen, nigdy w `env[].value` | to, że audit log nie staje się wyciekiem | brak | ◐ zasada; brak polityki admission |
| R3 | Logi kontenerów, audit log i journal wysyłane poza węzeł, z kontrolą integralności | logi po usunięciu poda i utracie węzła | ~29 MB w 80 min; Fluent Bit 4–6m CPU, 12–15 MiB RAM na węzeł | ✅ faza B |
| R4 | Telemetria runtime na każdym węźle (Falco) | procesy, pliki i połączenia w kontenerach, alert w chwili ataku | 8m CPU, 59–60 MiB RAM na węzeł | ✅ faza B |
| R5 | Ślad procesów i sond jądra (Tetragon) z filtrem eksportu, zapisany na dysk węzła | polecenia atakującego po usunięciu poda | 2–4m CPU, 100 MiB RAM; eksport 2,5 / 4,1 MB w 80 min | ✅ faza B |
| R6 | Audit log, telemetria i paczki dowodów jako dane wrażliwe | poufność i integralność samych dowodów | organizacyjny | ◐ prawa 0600/0700, łańcuch sum |
| R7 | `event-ttl` ≥ 24 h | eventy po upływie domyślnej 1 h | nie mierzony (rozmiar bazy k3s) | ✅ faza B |
| R8 | Nie wyłączać w całości odczytów kont `system:nodes` | nadużycie skradzionego poświadczenia węzła | **nie mierzony** | ☐ |
| R9 | Synchronizacja czasu na węzłach i na stacji analityka | korelacja źródeł na jednej osi czasu | brak | ✅ (`timedatectl`: NTP zsynchronizowany na obu węzłach, 2026-12-29) |
| R10 | Gotowe narzędzie triage i dostęp analityka przed incydentem | ulotny stan poda: procesy, gniazda, warstwa FS | triage poda: 3 s (ćwiczenie IR) | ✅ `make triage` |
| R11 | Przygotowana izolacja (NetworkPolicy) i świadomość jej granic | ogranicza szkodę bez niszczenia dowodów | brak | ✅ wzór w procedurze IR |
| R12 | Least privilege RBAC; `automountServiceAccountToken: false` tam, gdzie zbędny | ogranicza skutki (nie dowody) | brak | ◐ tylko w scenariuszach |

## R1. Audit log API servera

**Co włączyć.** Flagi API servera w [server.yaml](../infra/config/phase-b/server.yaml) (`audit-policy-file`,
`audit-log-path`, `audit-log-format=json`, rotacja: 100 MB × 10 plików, 30 dni) i polityka
[audit-policy.yaml](../infra/config/phase-b/audit-policy.yaml). Poziom zależy od wartości dowodowej i od ryzyka wycieku:

| Zasób | Poziom | Dlaczego |
|---|---|---|
| health, metrics, `leases`, `events`; odczyty kont `system:nodes` | None | szum (ale zob. R8) |
| `secrets`, `configmaps`, `serviceaccounts/token`, `tokenreviews` | Metadata | wyższy poziom zapisałby wartości sekretów |
| `pods/exec`, `attach`, `portforward`, `nodes/proxy` | Metadata | polecenie `exec` jest w `requestURI` |
| `selfsubjectaccessreviews`, `selfsubjectrulesreviews` | Request | o jakie uprawnienia pytał atakujący |
| `create/update/patch/delete` workloadów, RBAC, sieci, admission | RequestResponse | pełna specyfikacja, np. `privileged: true` |
| reszta | Metadata | kto, co, kiedy, skąd, z jakim wynikiem |

**Zachowuje** (pomiar końcowy, faza B):
- scenariusz 1: `create pods privesc` przez `dev:ci-deployer` z pełną specyfikacją (`hostPID`, `privileged`) i adnotacją,
  który RoleBinding na to pozwolił; `exec` z poleceniem `nsenter` w `requestURI`; `delete` przez atakującego;
- scenariusz 2: użycie tokenu `web-sa` (`user.extra` podaje nazwę poda, z którego pochodzi token), rozpoznanie uprawnień,
  `list pods`, `get secrets db-credentials` (bez wartości);
- scenariusz 3: `create` i `delete` Deploymentu `xmrig` przez `mining-sim:ci-deployer`;
- scenariusz 4: `dev-viewer` i jego sesje `exec` z poleceniami `env` i `cat /proc/1/environ`.

**Koszt.** 8282 zdarzenia, 9,39 MB w 4724 s fazy B, czyli ~6985 KiB/h i ~6311 zdarzeń/h (z aktywnością scenariuszy
i triage). Przy rotacji 100 MB × 10 to kilka dni historii na węźle; dłuższą retencję daje R3.

**Ryzyko.** Poziom RequestResponse dla podów zapisuje całą specyfikację, więc sekret wpisany w `env[].value` trafia
do logu (R2). `sourceIPs` żądania z tokenem SA użytym w podzie to adres **węzła**, nie poda; pod identyfikuje
`user.extra["authentication.kubernetes.io/pod-name"]`.

**Weryfikacja.** `make test` (znacznik w audit logu); w paczce triage `50-telemetry/audit.log.gz`.

## R2. Sekrety poza specyfikacją poda

**Co.** Sekrety podawać przez `env[].valueFrom.secretKeyRef` albo wolumen; zakazać literałów w `env[].value`
polityką admission (np. ValidatingAdmissionPolicy albo Kyverno). W labie polityki admission nie ma; zasada jest
pokazana w scenariuszu 4.

**Zachowuje.** To, że audit log nie przechowuje sekretów. Pomiar końcowy: wartość z `env-plain` była w 3 zdarzeniach
audit logu (8 wystąpień: `create` poda w żądaniu i odpowiedzi, `delete` przez admina i przez węzeł w odpowiedzi);
wartość z `env-secretref` w 0.

**Koszt.** Brak. **Weryfikacja.** `zcat audit.log.gz | grep -c <wartość>` w paczce scenariusza 4.

## R3. Logi poza węzłem, z kontrolą integralności

**Co.** Fluent Bit na każdym węźle ([values.yaml](../detection/central-log/values.yaml)) czyta logi kontenerów,
audit log i journal, buforuje na dysku węzła (`storage.type filesystem`) i wysyła do odbiornika
([collector.py](../detection/central-log/collector.py)). Odbiornik zapisuje porcje z łańcuchem sum SHA-256;
`collector.py verify` wykrywa zmianę zapisanych danych. Ostatnie ogniwo łańcucha trzeba zachować osobno
(np. w notatkach z incydentu). W labie odbiornik działa na stacji analityka; w produkcji: osobny system z zapisem
typu WORM (np. object storage z blokadą obiektów).

**Zachowuje.** Logi poda po jego usunięciu: w scenariuszu 3 po usunięciu Deploymentu odbiornik zwrócił linię startu
koparki (`koparka (SYMULACJA) start, pula stratum-pool:3333`), której nie ma już nigdzie w klastrze. Ponieważ alerty
Falco i eksport Tetragona to logi kontenerów, one też trafiają do odbiornika. Kopia audit logu przeżywa utratę serwera.

**Koszt.** 29 MB, 3259 porcji w ~80 min pomiaru, 0 błędów łańcucha; Fluent Bit 4–6m CPU, 12–15 MiB RAM na węzeł.

**Ryzyko.** Odbiornik gromadzi wszystko, co w logach: także tokeny i sekrety (R6). Token odbiornika jest w `.kube/`
(poza gitem).

**Weryfikacja.** `python3 detection/central-log/collector.py verify --dir <katalog>`; w paczce triage
`50-telemetry/central-containers.jsonl` i `central-verify.txt`.

## R4. Telemetria runtime: Falco

**Co.** Falco 0.45.2 z `modern_ebpf` ([values.yaml](../detection/falco/values.yaml)) i regułami projektu
([krycy-rules.yaml](../detection/falco/rules/krycy-rules.yaml), mapowanie ATT&CK: [attack-mapping.md](attack-mapping.md)).
Wymaga jądra z BTF i pełnej wirtualizacji; węzły w kontenerach LXC go nie uruchomią ([D-001](decisions.md)).
Zdarzenia Falco nie wychodzą poza klaster inaczej niż przez logi kontenera (R3); falcosidekick i wtyczka `k8saudit`
nie są w labie.

**Zachowuje.** Alert w chwili ataku z podem, kontenerem, procesem i węzłem. Pomiar końcowy: scenariusz 1 — 4 alerty
`nsenter` (Critical) i odczyt `/etc/shadow`; scenariusz 2 — odczyt tokenu i 3 kontakty z API; scenariusz 3 —
`Drop and execute new binary` (Critical) i port stratum; scenariusz 4 — odczyt `environ` w obu podach.
Żadna reguła nie zgłosiła samego utworzenia poda privileged: to widać tylko w audit logu (R1).

**Koszt.** 8m CPU, 59–60 MiB RAM na węzeł.

**Ryzyko.** `proc.cmdline` w alercie scenariusza 2 zawiera pełny token Bearer (1150 znaków). Alerty są danymi wrażliwymi (R6).

**Weryfikacja.** `make test` (wykrycie przez regułę projektu); reguła bez testu, który ją wyzwala, nie jest dowodem
detekcji (sekcja AI raportu, przypadek reguły stratum).

## R5. Ślad procesów i sond jądra: Tetragon

**Co.** Tetragon 1.8.0 z czterema politykami obserwującymi ([detection/tetragon](../detection/tetragon/README.md)),
**filtrem eksportu** (bez startów i końców procesów hosta oraz sond kubeletu) i zapisem do `/var/log/tetragon`
na dysku węzła (5 × 50 MB).

**Zachowuje.** Każde polecenie w kontenerze z argumentami, rodzicem i podem, także po usunięciu poda:
scenariusz 1 — 5 × `setns`, polecenia po ucieczce z flagą przestrzeni montowania hosta i nadal `pod=privesc`
(przypisanie po cgroupie); scenariusz 3 — `bprm_check` `/tmp/kdevtmpfsi` i `tcp_connect` na 3333.

**Koszt.** 2–4m CPU, 100 MiB RAM na węzeł; eksport 2,5 MB (serwer) i 4,1 MB (agent) w 80 min z filtrem.
Bez filtra pilotaż dał ~76 MB w kilka minut i rotacja zgubiła zdarzenia scenariusza. Szum polityki 02: 369 odczytów
tokenów przez kube-system i 66 przez procesy hosta w 80 min.

**Ryzyko.** Argumenty poleceń zawierają sekrety: w scenariuszu 2 pełny token w argumentach `wget` (4 zdarzenia).

**Weryfikacja.** Paczka triage `50-telemetry/tetragon-<węzeł>.jsonl.gz`; oś czasu `triage/timeline.py`.

Porównanie z Falco: [falco-vs-tetragon.md](falco-vs-tetragon.md). Jeśli tylko jedno narzędzie: Falco do alertów,
Tetragon do odtworzenia przebiegu; do forensics ważniejszy jest pełny ślad procesów niż sam alert.

## R6. Ochrona samych dowodów

**Co.** Audit log, telemetria, logi centralne i paczki triage traktować jak dane wrażliwe: dostęp tylko dla zespołu IR,
szyfrowanie w spoczynku, określona retencja i usuwanie; integralność przez sumy (paczka triage ma `SHA256SUMS`
i sumę archiwum, odbiornik ma łańcuch sum). W repo: `evidence/` i `.kube/` są poza gitem; triage tworzy paczkę
z prawami 0700/0600.

**Dlaczego.** Pomiar końcowy znalazł w dowodach: token Bearer (Falco, Tetragon), wartość sekretu z `env[].value`
(audit log), environ procesów (paczka triage scenariusza 4). Wyciek dowodów to wyciek tych sekretów.

**Weryfikacja.** `shasum -a 256 -c <paczka>.tar.gz.sha256`; `collector.py verify`.

## R7. Retencja eventów

**Co.** `event-ttl=24h` w [server.yaml](../infra/config/phase-b/server.yaml), albo eksport eventów (np. przez
event-exporter do R3), jeśli ma być dłużej.

**Zachowuje.** Scenariusz 1: 65 min po usunięciu poda faza A miała 0 eventów, faza B 5 (gdzie i kiedy działał pod).

**Koszt.** Nie mierzony: dłuższy TTL zwiększa bazę k3s.

## R8. Odczyty kont węzłów w audit logu

**Co.** Polityka labu wyłącza `get/list/watch` kont `system:nodes`, bo to największy szum. Rekomendacja: wyłączać
tylko najgłośniejsze zasoby (np. `nodes`, `pods` z `fieldSelector` własnego węzła) i zostawić na Metadata odczyty
`secrets` oraz `serviceaccounts/token`.

**Zachowuje.** Ślad użycia skradzionego poświadczenia kubeletu (np. po scenariuszu 1 na węźle-serwerze).

**Koszt.** **Nie zmierzyliśmy go.** Pomiar: zmienić regułę na Metadata, przełączyć fazę (`make phase-b`), odczekać
stały czas bez scenariuszy i policzyć zdarzenia `system:node:*` w audit logu. Nie podajemy szacunku zamiast pomiaru.

## R9. Synchronizacja czasu

**Co.** NTP na węzłach i na stacji analityka. Triage zapisuje `date -u` węzła (`30-node/date-utc.txt`) i czas stacji
(`00-metadata.txt`), więc rozjazd zegarów widać w paczce. **Zachowuje** możliwość ułożenia audit logu, Falco,
Tetragona i eventów na jednej osi czasu ([timeline.py](../triage/timeline.py)).

## R10. Triage przygotowany przed incydentem

**Co.** Skrypt [triage.sh](../triage/triage.sh) (`make triage NS=… POD=…`), kubeconfig analityka i dostęp do węzłów
(ssh/limactl) gotowe zawczasu; analityk nie robi `exec` do kontenera.

**Zachowuje.** To, czego nie zachowuje żadne źródło z R1–R5: procesy i gniazda kontenera, zapisywalną warstwę FS
(w scenariuszu 3: binarkę koparki 1 119 808 B i `config.json`), environ. Po usunięciu poda są utracone w obu fazach.

**Koszt.** Ćwiczenie IR: paczka z działającego poda w 3 s.

## R11. Izolacja przygotowana zawczasu

**Co.** CNI egzekwujący NetworkPolicy (w k3s: wbudowany kontroler kube-router) i wzór NetworkPolicy deny-all
w procedurze IR ([ir-procedure.md](ir-procedure.md), krok 3).

**Granice, zmierzone w ćwiczeniu IR:**
- NetworkPolicy **nie przerywa istniejącego połączenia**: kube-router akceptuje ruch `RELATED,ESTABLISHED` przed
  regułami polityki, więc połączenie koparki z pulą zostało `ESTAB` po nałożeniu deny-all;
- nowy pod z pasującą etykietą miał przez krótki czas po starcie działający ruch (zapytanie DNS w chwili startu
  przeszło, 20 s później już nie).

Przerwanie istniejącego połączenia wymaga usunięcia poda (po triage) albo usunięcia wpisów conntrack na węźle.

## R12. Least privilege

**Co.** Role tylko z potrzebnymi czasownikami, bez `pods/exec` i bez tworzenia podów dla kont CI, jeśli nie muszą;
`automountServiceAccountToken: false` dla podów, które nie rozmawiają z API; Pod Security Admission `baseline`
lub `restricted` (zablokowałby pod privileged ze scenariusza 1). To ogranicza skutki ataku, a nie zbiera dowodów,
ale jest tańsze niż każde źródło dowodów.

## Czego ta konfiguracja nie zachowuje

Także w fazie B po usunięciu poda zostają utracone: **wynik** poleceń `exec` (audit ma polecenie, nie wyjście),
**pamięć procesów** i **zapisywalna warstwa FS** (binarka koparki). Jedynym sposobem jest zabezpieczenie przed
usunięciem poda (R10, krok 2 procedury IR). Zrzut pamięci kontenera (checkpoint, rozszerzenie X.1) nie jest
zrealizowany. Historia zużycia CPU nie jest przechowywana (metrics-server trzyma tylko bieżącą próbkę).

## Minimalny zestaw

Jeśli budżet pozwala tylko na część: **R1 + R3 + R7** (audit log, logi poza węzłem, eventy 24 h) dają tożsamość
atakującego i przebieg operacji API we wszystkich czterech scenariuszach, bez agentów eBPF. **R4/R5** dodają to, co
działo się wewnątrz kontenera. **R2, R6, R12** nic nie kosztują i powinny być zawsze.
