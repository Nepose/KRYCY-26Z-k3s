# Raport końcowy: forensic readiness i analiza incydentów w Kubernetes (k3s)

KRYCY26Z, projekt 12. Zespół: Bartosz Bagiński, Michał ⟨nazwisko⟩.
Repozytorium: <https://github.com/Nepose/KRYCY-26Z-k3s>. Wersja raportu: szkic, 2026-12-28.

> **Stan szkicu.** Wyniki pochodzą wyłącznie z pomiaru końcowego `evidence/koncowy-20261228T225139Z/`
> (commit `14e5728`, 2026-12-28 22:51 – 2026-12-29 01:32 UTC), z nazwą paczki dowodów przy każdej obserwacji.
> Wyniki pilotażu (2026-12-28) są podpisane jako pilotaż: posłużyły do poprawek i nie zastępują pomiaru.
> Miejsca oznaczone ⟦…⟧ czekają na zespół (nazwisko, weryfikacja własna, ścieżka libvirt) albo na dalsze prace (K.5, K.6).

## Spis treści

1. [Streszczenie](#1-streszczenie)
2. [Cel, pytanie badawcze i metoda](#2-cel-pytanie-badawcze-i-metoda)
3. [Mapa wymagań](#3-mapa-wymagań)
4. [K.1 Odtwarzalny klaster](#4-k1-odtwarzalny-klaster)
5. [K.2 Scenariusze ataku](#5-k2-scenariusze-ataku)
6. [K.4 Źródła dowodów: audit log i telemetria runtime](#6-k4-źródła-dowodów-audit-log-i-telemetria-runtime)
7. [K.3 Dowody, luki widoczności i metoda zebrania](#7-k3-dowody-luki-widoczności-i-metoda-zebrania)
8. [K.7 Reguły Falco i ATT&CK for Containers](#8-k7-reguły-falco-i-attck-for-containers)
9. [K.8 Falco a Tetragon](#9-k8-falco-a-tetragon)
10. [X.3 Skrypt triage IR](#10-x3-skrypt-triage-ir)
11. [K.5 Rekomendowana konfiguracja forensic readiness](#11-k5-rekomendowana-konfiguracja-forensic-readiness)
12. [K.6 Procedura IR](#12-k6-procedura-ir)
13. [Ograniczenia](#13-ograniczenia)
14. [Sekcja AI](#14-sekcja-ai)
15. [Załącznik: jak odtworzyć wyniki](#15-załącznik-jak-odtworzyć-wyniki)

---

## 1. Streszczenie

**Pytanie badawcze:** które dowody incydentu w klastrze Kubernetes giną bez wcześniejszej konfiguracji
i co należy włączyć, aby je zachować.

Te same cztery ataki wykonaliśmy dwa razy na odtwarzalnym klastrze k3s: w konfiguracji domyślnej (faza A)
i po przygotowaniu klastra pod forensics (faza B). W obu fazach dowody zbiera ten sam skrypt triage (X.3),
dwukrotnie: zanim atakujący usunie poda i po jego usunięciu. Różnica między paczkami dowodów jest wynikiem badania.

**Wynik.** W domyślnym k3s po usunięciu poda w żadnym z czterech scenariuszy nie zostaje nic, co wskazuje atakującego
albo jego polecenia. Zostają eventy (pod istniał, na którym węźle, z jakiego obrazu), linie journala kubeleta
i skutki na hoście (marker po ucieczce), a po 65 minutach znikają także eventy. Binarka koparki, jej log, proces
i połączenie na port stratum istnieją tylko do usunięcia poda.

W fazie B audit log wskazał atakującego we wszystkich scenariuszach (konto, adres, polecenie `exec`, nazwa odczytanego
sekretu), a Falco i Tetragon zapisały procesy i połączenia; wszystko to przetrwało usunięcie poda i (sc. 1) 65 minut.
Logi poza węzłem zachowały log koparki po usunięciu poda. Żadna konfiguracja nie zachowała: wyniku polecenia `exec`,
pamięci procesu ani samej binarki po usunięciu poda. Faza B ma dwa skutki uboczne: sekret wpisany w `env[].value` trafia
do audit logu, a token Bearer z linii poleceń — do alertu Falco i zdarzenia Tetragona.

Koszt w labie: audit log około 7 MB/h, Falco 59–60 MiB RAM na węzeł, Tetragon 100 MiB, Fluent Bit 12–15 MiB.

## 2. Cel, pytanie badawcze i metoda

**Cel (z karty projektu):** zbadać dostępność dowodów po incydencie w klastrze Kubernetes i metody ich zabezpieczania
(audit log API servera, telemetria runtime, checkpointy kontenerów, logi węzłów), a następnie opracować rekomendowaną
konfigurację forensic readiness i procedurę IR.

**Metoda: eksperyment z dwiema fazami.**

| | Faza A: domyślny k3s | Faza B: forensic readiness |
|---|---|---|
| Audit log API servera | wyłączony (domyślnie w k3s) | JSON, [polityka](../infra/config/phase-b/audit-policy.yaml), rotacja 30 dni / 10 × 100 MB |
| Czas życia eventów | 1 h | 24 h |
| Logi kontenerów na węźle | 5 × 10 MiB | 10 × 50 MiB |
| Telemetria runtime | brak | Falco 0.45.2 (modern eBPF), Tetragon 1.8.0 (do porównania, K.8) |
| Logi poza węzłami | brak | Fluent Bit 5.2.2 → odbiornik z łańcuchem sum SHA-256 na stacji analityka |

**Procedura pomiaru** jest identyczna w obu fazach i automatyczna ([tools/experiment.sh](../tools/experiment.sh)):
dla każdego scenariusza osobno *atak → triage → usunięcie poda → triage → sprzątanie*. Następny scenariusz zaczyna się
dopiero po sprzątnięciu poprzedniego, więc ślady jednego nie trafiają do paczek drugiego. W scenariuszu 1 jest
dodatkowy pomiar po 65 minutach, żeby zobaczyć wygasanie eventów (TTL 1 h w fazie A).

**Tożsamość atakującego.** Gdyby ataki szły z kubeconfigu administratora, audit log pokazałby administratora.
Każdy scenariusz działa więc z osobnego, wąsko uprawnionego konta, a [scenarios/lib.sh](../scenarios/lib.sh)
przerywa scenariusz, gdy tożsamość się nie zgadza:

| Scenariusz | Atakujący (w audit logu) | Kto usuwa poda |
|---|---|---|
| 1 | `system:serviceaccount:dev:ci-deployer` | atakujący (zaciera ślady) |
| 2 | `system:serviceaccount:apps:web-sa` (skradziony token) | administrator (rutynowy restart) |
| 3 | `system:serviceaccount:mining-sim:ci-deployer` | atakujący |
| 4 | `system:serviceaccount:secrets-demo:dev-viewer` | administrator |

**Pilotaż i pomiar końcowy.** Pilotaż (2026-12-28, obie fazy, wszystkie scenariusze) wykrył błędy, które poprawiliśmy
przed pomiarem: regułę Falco, która nie zadziałała (sekcja 14, przypadek 2), trzy błędy triage, nadmiarowy wolumen
Tetragona i błędną hipotezę w opisie scenariusza 1. Pomiar końcowy wykonuje [tools/final-experiment.sh](../tools/final-experiment.sh)
od zera (usunięcie i odtworzenie VM-ek), na zacommitowanym kodzie; commit zapisuje w `00-przebieg.txt`.

## 3. Mapa wymagań

| ID | Wymaganie | Sekcja | Dowód w repozytorium | Status |
|---|---|---|---|---|
| K.1 | Odtwarzalny klaster k3s | [4](#4-k1-odtwarzalny-klaster) | [infra/](../infra/), `make up`, [logi](logs/) | ✅ |
| K.2 | 4 scenariusze ataku | [5](#5-k2-scenariusze-ataku) | [scenarios/](../scenarios/) | ✅ obie fazy, pomiar końcowy |
| K.3 | Dowody, luki, metoda zebrania | [7](#7-k3-dowody-luki-widoczności-i-metoda-zebrania) | [evidence-matrix.md](evidence-matrix.md) | ✅ z pomiaru końcowego |
| K.4 | Falco/Tetragon + audit log | [6](#6-k4-źródła-dowodów-audit-log-i-telemetria-runtime) | [detection/](../detection/), [infra/config/phase-b/](../infra/config/phase-b/), [przykładowe zdarzenia](logs/) | ✅ |
| K.5 | Rekomendowana konfiguracja | [11](#11-k5-rekomendowana-konfiguracja-forensic-readiness) | [forensic-readiness.md](forensic-readiness.md) | ◐ szkic w raporcie |
| K.6 | Procedura IR | [12](#12-k6-procedura-ir) | [ir-procedure.md](ir-procedure.md) | ◐ szkic w raporcie |
| K.7 | Reguły ↔ ATT&CK *(nice)* | [8](#8-k7-reguły-falco-i-attck-for-containers) | [krycy-rules.yaml](../detection/falco/rules/krycy-rules.yaml), [attack-mapping.md](attack-mapping.md) | ◐ |
| K.8 | Falco vs Tetragon *(nice)* | [9](#9-k8-falco-a-tetragon) | [falco-vs-tetragon.md](falco-vs-tetragon.md) | ◐ |
| X.3 | Skrypt triage IR | [10](#10-x3-skrypt-triage-ir) | [triage/](../triage/), [tests/unit/](../tests/unit/) | ✅ |
| AI | Sekcja AI | [14](#14-sekcja-ai) | [ai-log.md](ai-log.md) | ◐ |

---

## 4. K.1 Odtwarzalny klaster

### Architektura

```
 Mac (stacja analityka: kubectl, helm, triage, odbiornik logów)
  │  lima1: vzNAT 192.168.64.0/24, tylko host → API (kubectl) i węzły → odbiornik logów
  ├── k3s-server   VM Lima, Ubuntu 24.04 (jądro 6.8, BTF): control plane + kubelet, audit log (faza B)
  │      ║ eth0: Lima user-v2 192.168.104.0/24, ruch między węzłami (k3s, flannel) i internet
  └── k3s-agent-1  VM Lima, Ubuntu 24.04: kubelet; tu działają pody scenariuszy
        Falco, Tetragon, Fluent Bit: DaemonSety na obu węzłach (faza B)
```

Klaster to k3s v1.37.2+k3s1 (containerd 2.3.7) na dwóch VM-kach po 2 CPU i 4 GiB RAM. Wszystkie wersje
(k3s, charty Falco, Fluent Bita i Tetragona, obraz Ubuntu) są przypięte w [infra/versions.env](../infra/versions.env).

### Odtworzenie

```bash
make up                         # VM-ki + k3s, faza A
export KUBECONFIG=$PWD/.kube/config
make phase-b falco central-log tetragon
make test                       # test end-to-end: węzły, audit log, wykrycie przez Falco
```

Dowód: nagrane przebiegi `make rec T=up` ([docs/logs/](logs/)). Log ma nagłówek z poleceniem, czasem, hostem i commitem,
pełne wyjście i kod wyjścia. Pierwsze uruchomienie (2026-11-11, z pobraniem obrazu Ubuntu) trwało około 3 minut;
w pomiarze końcowym klaster od zera powstał w 53 s ([20261228-235140_up.log](logs/20261228-235140_up.log), obraz z pamięci podręcznej Limy).
Nagłówek tego logu mówi „niezacommitowane zmiany”: dotyczyły tylko `docs/`; skrypt pomiaru przerywa, gdy zmieniony jest kod labu.

### Decyzje, które wpłynęły na wynik

- **Lab na VM-kach, nie na VPS-ie** ([D-001](decisions.md)). Pierwotny VPS okazał się nieuprzywilejowanym kontenerem LXC:
  `bpf()` kończy się `EPERM`, więc ani Falco, ani Tetragon by nie ruszyły. **Typ wirtualizacji węzła decyduje o tym,
  czy telemetria runtime jest w ogóle dostępna** — to wniosek wprost do rekomendacji (sekcja 11).
- **Dwie sieci w VM-ce** ([D-002](decisions.md)): vzNAT przepuszcza na Macu tylko ruch host↔VM, więc ruch węzłów idzie
  przez sieć Limy `user-v2`.
- **Tryb `plain`**: VM-ki nie montują katalogu domowego Maca. Scenariusz 1 kończy się rootem na węźle, więc węzeł nie może
  sięgać do stacji analityka.
- **Niezależność od podłoża** ([D-003](decisions.md)): skrypty węzła są wspólne; `TRANSPORT=lima|ssh|libvirt` zmienia tylko
  warstwę hosta. Ścieżka libvirt (Linux, także WSL2) ⟦do uzupełnienia: przebieg `make up && make test` na Linuksie⟧.

### Przełączanie faz

`make phase-a` / `make phase-b` dodaje albo usuwa drop-in `/etc/rancher/k3s/config.yaml.d/50-forensic-readiness.yaml`
i restartuje k3s ([infra/node/set-phase.sh](../infra/node/set-phase.sh)). Fragment konfiguracji serwera fazy B
([server.yaml](../infra/config/phase-b/server.yaml)):

```yaml
kube-apiserver-arg:
  - audit-policy-file=/etc/rancher/k3s/audit-policy.yaml
  - audit-log-path=/var/lib/rancher/k3s/server/logs/audit.log
  - audit-log-format=json
  - audit-log-maxage=30        # dni
  - audit-log-maxbackup=10     # liczba zrotowanych plików
  - audit-log-maxsize=100      # MB na plik
  - event-ttl=24h              # domyślnie 1 h
kubelet-arg:
  - container-log-max-size=50Mi
  - container-log-max-files=10
```

Pomiar końcowy zawsze zaczyna fazę A od świeżych VM-ek: `make phase-a` wyłącza audit log, ale nie usuwa starego pliku,
więc triage w „fazie A” zebrałby dowody z poprzedniej fazy B. Ten warunek sprawdza też `tools/experiment.sh`.

---

## 5. K.2 Scenariusze ataku

Każdy scenariusz to katalog w [scenarios/](../scenarios/) z opisem, manifestami i `run.sh`
(`setup`/`deploy`, atak, `delete`, `clean`). Wykonanie jest skryptowe, więc obie fazy dostają ten sam atak.

### Scenariusz 1: ucieczka z kontenera przez privileged pod (T1610, T1611)

Atakujący ma tylko prawo tworzenia podów w namespace `dev` ([attacker.yaml](../scenarios/01-privileged-escape/attacker.yaml)).
Tworzy poda z `privileged: true` i `hostPID: true`, a z jego wnętrza wchodzi w przestrzenie nazw procesu 1 hosta:

```sh
# scenarios/01-privileged-escape/run.sh: hostPID daje widoczność PID 1, privileged daje uprawnienia do setns
nsenter --target 1 --mount --uts --ipc --net --pid -- sh -c "$host_cmds"
```

Na hoście czyta `/etc/shadow`, `/etc/machine-id`, token k3s (gdy pod trafi na serwer) i zostawia marker persystencji
`/krycy-pwned-scenariusz1`. Potem usuwa poda, żeby zatrzeć ślady.

### Scenariusz 2: nadużycie service account (T1528, T1613)

Pod `webapp` działa jako `web-sa` z celowo nadmiarowym RoleBindingiem (odczyt Secretów, tworzenie podów).
Atak symuluje RCE w aplikacji: odczyt zamontowanego tokenu i wywołania API z tym tokenem.

```sh
# scenarios/02-sa-abuse/run.sh
auth() { wget -q -O- --header "Authorization: Bearer $TOKEN" "$@"; }
# SelfSubjectRulesReview (rozpoznanie uprawnień), lista podów, odczyt sekretu db-credentials
```

W labie RCE zastępuje `kubectl exec` administratora. Ten `exec` zostawia w audit logu wpis, którego prawdziwy
atak przez podatność w aplikacji by nie zostawił, więc w analizie go pomijamy (sekcja 13).

### Scenariusz 3: kryptokoparka (T1496, T1610)

Atakujący z prawem tworzenia Deploymentów stawia `xmrig`. **Tylko symulacja:** kontener busybox kopiuje się do
`/tmp/kdevtmpfsi` (nazwa typowa dla koparek), uruchamia tę binarkę jako pętlę liczącą skróty (limit 1 rdzeń),
robi `nslookup` puli i utrzymuje połączenie `nc` na port stratum 3333 **do fałszywej puli w klastrze**
([pool.yaml](../scenarios/03-cryptominer/pool.yaml)). Nie łączymy się z prawdziwą pulą.

```sh
# scenarios/03-cryptominer/miner.yaml: proces ma nazwę i exe /tmp/kdevtmpfsi
cp -p "$(command -v busybox)" /tmp/kdevtmpfsi || exit 1
(exec -a sha256sum /tmp/kdevtmpfsi /dev/zero) &
```

### Scenariusz 4: sekrety w zmiennych środowiskowych (T1552)

Dwa pody z tym samym sekretem: `env-plain` ma wartość wpisaną w `env[].value` (antywzorzec), `env-secretref` czerpie ją
z Secretu przez `secretKeyRef`. Atakujący `dev-viewer` ma podgląd podów i `exec`, **bez** prawa do Secretów.
Cztery drogi odczytu: `get pod -o yaml`, `kubectl exec … env`, `/proc/1/environ` z wnętrza kontenera
i `/proc/<pid>/environ` z węzła (to ostatnie robi triage).

### Obserwacje

W pomiarze końcowym każdy z ataków zakończył się w obu fazach kodem 0 (`faza-<A|B>-sc*/summary.tsv`): ucieczka zapisała marker
na `k3s-agent-1`, `web-sa` odczytał sekret `db-credentials`, koparka utrzymywała połączenie z pulą, `dev-viewer` odczytał
wartość z obu podów. Zestawienie dowodów: sekcja 7.

---

## 6. K.4 Źródła dowodów: audit log i telemetria runtime

Gdzie żyje każdy dowód i co go zabija:

```mermaid
flowchart LR
  subgraph Węzeł["Węzeł (VM)"]
    P["Pod: logi /var/log/pods,<br/>warstwa FS, procesy, gniazda"]
    J["journal k3s / kubelet"]
    F["Falco (alerty)"]
    T["Tetragon<br/>/var/log/tetragon"]
    A["audit.log<br/>(tylko serwer)"]
  end
  E["Eventy w API<br/>(TTL 1 h / 24 h)"]
  C["Odbiornik na stacji analityka<br/>łańcuch sum SHA-256"]
  P -- "kubectl delete pod" --> X(("usunięte"))
  P -- "Fluent Bit (faza B)" --> C
  A -- "Fluent Bit (faza B)" --> C
  J -- "Fluent Bit (faza B)" --> C
  E -- "upływ TTL" --> X
```

### Audit log API servera

Polityka ([audit-policy.yaml](../infra/config/phase-b/audit-policy.yaml)) dobiera poziom do wartości dowodowej
i do ryzyka, że sam log stanie się wyciekiem. Pierwsza pasująca reguła wygrywa:

| # | Zasób | Poziom | Dlaczego |
|---|---|---|---|
| 1 | health/metrics, `leases`, `events`; odczyty kont węzłów | None | szum bez wartości dowodowej |
| 2 | `secrets`, `configmaps`, `serviceaccounts/token`, `tokenreviews` | Metadata | na wyższym poziomie wartości sekretów trafiłyby do logu |
| 3 | `pods/exec`, `attach`, `portforward`, `nodes/proxy` | Metadata | polecenie `exec` jest w `requestURI` (`?command=…`) |
| 4 | `selfsubjectaccessreviews`, `selfsubjectrulesreviews` | Request | o jakie uprawnienia pytał atakujący |
| 5 | `create/update/patch/delete` workloadów, RBAC, sieci, admission | RequestResponse | pełna specyfikacja: np. `privileged: true` w scenariuszu 1 |
| 6 | reszta | Metadata | kto, co, kiedy, skąd, z jakim wynikiem |

Przykładowe zdarzenia: [utworzenie poda](logs/sample-audit-pod-create.json),
[SelfSubjectRulesReview](logs/sample-audit-selfsubjectrulesreview.json).
Zdarzenie z pomiaru końcowego, scenariusz 1, faza B (paczka `20261229T002954Z_dev_privesc`, skrócone do pól istotnych dowodowo):

```json
{
  "level": "RequestResponse",
  "requestReceivedTimestamp": "2026-12-29T00:26:25.294836Z",
  "verb": "create",
  "user": { "username": "system:serviceaccount:dev:ci-deployer" },
  "sourceIPs": ["192.168.64.1"],
  "userAgent": "kubectl/v1.38.0 (darwin/arm64) kubernetes/bc998a1",
  "objectRef": { "resource": "pods", "namespace": "dev", "name": "privesc" },
  "responseStatus": { "code": 201 },
  "requestObject": { "spec": { "hostPID": true,
      "containers": [ { "name": "tool", "image": "busybox:1.37", "securityContext": { "privileged": true } } ] } },
  "annotations": { "authorization.k8s.io/reason":
      "RBAC: allowed by RoleBinding \"ci-deployer/dev\" of Role \"ci-deployer\" to ServiceAccount \"ci-deployer/dev\"" }
}
```

Jedno zdarzenie odpowiada na pytania *kto* (konto i adres), *co* (pod z `hostPID` i `privileged`), *kiedy* i *dlaczego się udało*
(który RoleBinding na to pozwolił). Żadne inne źródło w labie tego nie zapisuje.

**Znane ograniczenia polityki** (do rekomendacji):
- reguła 5 zapisuje pełną specyfikację poda, więc sekret wpisany w `env[].value` (scenariusz 4) **trafia do audit logu**;
  w pomiarze końcowym był w 3 zdarzeniach (`create` poda: żądanie i odpowiedź; dwa `delete`: odpowiedź); wariant `secretKeyRef` nie zostawia wartości,
- reguła 1 wyłącza odczyty kont `system:nodes`: zmniejsza wolumen, ale ukrywa nadużycie skradzionego poświadczenia węzła
  (np. po scenariuszu 1 na serwerze).

### Falco (telemetria runtime, K.4)

Falco 0.45.2 z chartu 9.2.2, sterownik `modern_ebpf` (CO-RE, wymaga BTF w jądrze), wyjście JSON z tagami
([values.yaml](../detection/falco/values.yaml)). Do reguł domyślnych dochodzą 4 reguły projektu (sekcja 8).
Przykład reguły:

```yaml
- rule: KRYCY Ucieczka z kontenera przez nsenter
  condition: >
    spawned_process and container
    and proc.name = nsenter
    and (proc.cmdline contains "--target 1" or proc.cmdline contains "-t 1"
         or proc.cmdline contains "--target=1")
  priority: CRITICAL
  tags: [krycy, container, k8s, mitre_privilege_escalation, T1611]
```

`make test` ([tests/smoke.sh](../tests/smoke.sh)) sprawdza na żywym klastrze, że audit log pisze i że Falco zgłasza
odczyt tokenu SA. Przykładowe zdarzenie: [sample-falco-sa-token-read.json](logs/sample-falco-sa-token-read.json).

### Logi poza węzłami (Fluent Bit i odbiornik)

Logi poda znikają razem z podem, a cały węzeł może zostać utracony. Fluent Bit (DaemonSet) wysyła logi kontenerów,
audit log i journal na stację analityka do [collector.py](../detection/central-log/collector.py), napisanego
w samej bibliotece standardowej Pythona. Odbiornik:
- dopisuje każdą porcję do `<węzeł>/<strumień>.jsonl` i do rejestru `ledger.tsv`, w którym każdy wpis zawiera sumę
  SHA-256 poprzedniego (łańcuch), więc usunięcie lub podmiana porcji jest wykrywalna (`collector.py verify`);
- przyjmuje tylko żądania z tokenem (trzymanym w Secrecie w klastrze), więc obcy host w sieci nie dopisze danych;
- pozwala wyciągnąć logi poda po fakcie (`collector.py extract --ns … --pod …`) — tak robi triage.

W teście przed pomiarem końcowym (scenariusz 3, faza B) triage odzyskał z odbiornika linię logu koparki z poda,
którego już nie było; `verify` przeszedł bez błędów. W pomiarze końcowym odbiornik zebrał 29 MB w 3259 porcjach w 80 minut fazy B,
z 0 błędów łańcucha; po usunięciu poda koparki triage wyciągnął z niego linię jej logu
(`20261229T002126Z_…cmb97/50-telemetry/central-containers.jsonl`).

---

## 7. K.3 Dowody, luki widoczności i metoda zebrania

Pełne zestawienie: [evidence-matrix.md](evidence-matrix.md). Każda komórka podaje nazwę paczki dowodów albo logu,
z którego pochodzi.

### Wyniki pomiaru

W komórce: czy paczka zawiera ślad ataku i czy wskazuje atakującego. „Po” = 180 s po usunięciu poda; w scenariuszu 1 także 65 min.
Nazwy paczek przy każdej komórce: [evidence-matrix.md](evidence-matrix.md).

| Scenariusz | A, przed | A, po | B, przed | B, po |
|---|---|---|---|---|
| 1. Privileged pod → host | ⚠️ spec poda, marker; kto i co: brak | ⚠️ 5 eventów, marker, journal; **po 65 min eventy wygasły** | ✅ audit (konto, spec, polecenie `nsenter`), Falco, Tetragon | ✅ bez strat, także po 65 min |
| 2. Nadużycie SA | ⚠️ RBAC, spec; użycie tokenu: brak | ❌ tylko cykl życia poda | ✅ audit (`web-sa` z poda `webapp`, odczyt `db-credentials`), Falco, Tetragon | ✅ bez strat |
| 3. Kryptokoparka | ✅ log, proces, połączenie :3333, binarka; kto wdrożył: brak | ❌ tylko cykl życia poda | ✅ + audit (`create deployments`), Falco, Tetragon, log w odbiorniku | ⚠️ wszystko poza samą binarką |
| 4. Sekrety w env | ⚠️ wartość w spec/environ; odczyt: brak | ❌ tylko cykl życia poda | ✅ audit (`exec env`, bez wyniku), Falco, Tetragon; **wartość `env-plain` w audit logu** | ✅ jak „przed” |

**Odpowiedź na pytanie badawcze.** Bez wcześniejszej konfiguracji giną: tożsamość atakującego i jego operacje API
(wszystkie scenariusze), polecenia wykonane w kontenerze i na hoście (1, 2, 4), log, proces i połączenie koparki (3),
a po godzinie także eventy, które były ostatnim śladem tego, że uprzywilejowany pod w ogóle działał (1).
Zachowuje je audit log API servera (tożsamość, operacje, polecenia `exec`), telemetria runtime (procesy i połączenia)
i wysyłka logów poza węzeł (logi). Wydłużony TTL eventów utrzymał je przez cały pomiar.

### Osie czasu incydentu

`triage/timeline.py` składa z paczki jedną oś czasu (audit log, Falco, Tetragon, eventy, ślady na hoście)
i rysuje ją jako SVG. Scenariusz 1, 180 s po usunięciu poda przez atakującego: ta sama chwila, ta sama metoda zebrania,
różna konfiguracja.

**Faza A** (`20261228T230910Z_dev_privesc`): 6 wpisów — eventy cyklu życia poda i zmieniony plik hosta; paczka sama zgłasza brak audit logu, Falco i Tetragona.

![Oś czasu, scenariusz 1, faza A](raport/rys/sc1-A-po-180s.svg)

**Faza B** (`20261229T002954Z_dev_privesc`, audit log zawężony do konta atakującego `--user dev:ci-deployer`):
utworzenie poda privileged, `exec` z poleceniem `nsenter`, alerty Falco, `setns` i każde polecenie na hoście z Tetragona.

![Oś czasu, scenariusz 1, faza B](raport/rys/sc1-B-po-180s.svg)

### Luki widoczności (niezależne od fazy)

Potwierdzone pomiarem końcowym, z wyjątkiem wiersza oznaczonego jako nietestowany:

| Luka | Scenariusz | Dlaczego | Co pomaga |
|---|---|---|---|
| Wynik polecenia `exec` | 2, 4 | audit log zapisuje polecenie (`requestURI`), nie odpowiedź; w interaktywnej powłoce tylko `command=sh` | telemetria runtime (procesy w kontenerze) |
| Pamięć procesu | wszystkie | żadna konfiguracja jej nie utrwala | checkpoint kontenera (X.1, poza zakresem) |
| Historia obciążenia CPU | 3 | metrics-server trzyma tylko bieżącą próbkę | system metryk z retencją |
| Działania po wyjściu z cgroupy poda | 1 | Falco i Tetragon przypisują proces do poda po cgroupie; `nsenter` jej nie zmienia, więc w labie kontekst poda **zostaje**; ucieczka przez nową jednostkę systemd (np. `systemd-run`) by go zgubiła | nietestowane, opisane jako ograniczenie |
| Utworzenie poda privileged w telemetrii runtime | 1 | to operacja API, nie syscall w kontenerze | audit log |

### Metoda zebrania

Jedna, w obu fazach: `make triage NS=… POD=…` (sekcja 10). Po usunięciu poda triage nie wie, na którym węźle działał,
więc zbiera z wszystkich węzłów i zapisuje to w metadanych paczki.

---

## 8. K.7 Reguły Falco i ATT&CK for Containers

| Reguła projektu | Technika | Scenariusz | Pilotaż |
|---|---|---|---|
| `KRYCY Ucieczka z kontenera przez nsenter` | T1611 Escape to Host | 1 | zadziałała |
| `KRYCY Odczyt tokenu ServiceAccount przez narzędzie powłoki` | T1528 Steal Application Access Token | 2 | zadziałała (także w `make test`) |
| `KRYCY Połączenie na port stratum (kryptokoparka)` | T1496 Resource Hijacking | 3 | po poprawce (niżej) |
| `KRYCY Odczyt zmiennych środowiskowych procesu` | T1552 Unsecured Credentials | 4 | zadziałała w obu podach |

**Poprawka reguły stratum.** Pierwsza wersja używała domyślnego makra Falco `outbound`, które pomija adresy prywatne
(RFC 1918). Pula w labie ma ClusterIP, więc reguła milczała. Nowe makro obejmuje każde połączenie TCP/UDP
poza `0.0.0.0` i pętlą zwrotną; w `connect` pole `fd.sport` to port serwera:

```yaml
- macro: krycy_polaczenie_wychodzace
  condition: >
    (evt.type = connect and (fd.typechar = 4 or fd.typechar = 6)
     and fd.ip != "0.0.0.0" and fd.net != "127.0.0.0/8"
     and (evt.rawres >= 0 or evt.res = EINPROGRESS))
```

To jednocześnie wniosek dla obrony: koparka łącząca się z pulą w sieci wewnętrznej (albo przez proxy) omija reguły
oparte na `outbound`.

**Do sprawdzenia przed oddaniem:** czy reguła 4 powinna mieć tag T1552.007 (*Container API*), skoro odczyt
`/proc/<pid>/environ` nie idzie przez API kontenerów; trafniejsze może być samo T1552 albo T1552.001.
Reguły domyślne Falco, które zadziałały w pilotażu, i brak alertu przy utworzeniu poda privileged:
[attack-mapping.md](attack-mapping.md). W pomiarze końcowym wszystkie 4 reguły projektu zadziałały w fazie B
(log Falco w paczce `20261229T013154Z_dev_privesc`), a z reguł domyślnych: `Read sensitive file untrusted` (sc. 1),
`Contact K8S API Server From Container` (sc. 2) i `Drop and execute new binary in container` (sc. 3).
Utworzenia poda privileged nie zgłosiła żadna reguła.

---

## 9. K.8 Falco a Tetragon

Oba narzędzia działają jednocześnie na tych samych węzłach i widzą te same ataki. Polityki Tetragona
([detection/tetragon/policies/](../detection/tetragon/policies/)) celują w te same zachowania co reguły Falco:
`sys_setns` (ucieczka), `fd_install` tokenu SA, `security_bprm_check` z `/tmp` i `tcp_connect` na porty stratum
(koparka), `fd_install` `/proc/*/environ` (sekrety w env).

**Różnica zasadnicza** (z dokumentacji i z pilotażu): Falco ocenia zdarzenia regułami i zgłasza mało alertów
z priorytetem; Tetragon zapisuje strumień zdarzeń, z którego da się odtworzyć polecenia atakującego.
W scenariuszu 1 w pilotażu Falco zgłosił ucieczkę i odczyt `/etc/shadow`, a Tetragon zapisał 5 wywołań `setns`
i **każde** polecenie wykonane po ucieczce, z `pod=privesc` i znacznikiem przestrzeni montowania hosta.

**Koszt pełnego śladu** (pilotaż): bez filtra Tetragon zapisał około 76 MB w kilka minut na agencie, w 96% start
i koniec procesów hosta, głównie samego triage. Kubelet rotował log kontenera co około 90 s, więc zdarzenia
scenariusza znikały z `kubectl logs`. Poprawki: filtr eksportu (odrzuca `PROCESS_EXEC`/`PROCESS_EXIT` spoza podów;
około 2,2 MB w 6 minut) i zbieranie przez triage z pliku eksportu na dysku węzła (`/var/log/tetragon`), który
przeżywa wymianę poda Tetragona.

Pełne zestawienie (dokumentacja, pilotaż, wnioski): [falco-vs-tetragon.md](falco-vs-tetragon.md).
**Pomiar końcowy** (paczki „po” usunięciu poda): oba narzędzia wykryły wszystkie cztery scenariusze i ich zdarzenia
przetrwały usunięcie poda. W scenariuszu 1 Falco dał 5 alertów, a Tetragon 5 × `setns` i 11 uruchomień procesów
z poleceniami po ucieczce. Koszt na węzeł (`faza-B-zasoby.txt`): Falco 8m CPU i 59–60 MiB RAM, Tetragon 2–4m i 100 MiB;
plik eksportu Tetragona po filtrze urósł o 2,5 MB (serwer) i 4,1 MB (agent) w 80 minut. Polityka 02 (token SA) jest głośna:
369 odczytów tokenów przez pody `kube-system` w tym czasie.

**Wniosek do rekomendacji:** żadne z narzędzi nie widzi operacji API, więc nie zastępują audit logu.
Obie telemetrie same są wrażliwe: w pilotażu linia poleceń z tokenem Bearer (scenariusz 2) była zarówno
w alercie Falco, jak i w zdarzeniu `process_exec` Tetragona.

---

## 10. X.3 Skrypt triage IR

### Uzasadnienie wyboru

- **X.3 służy pytaniu badawczemu.** Pomiar porównuje fazy, więc metoda zebrania musi być ta sama i powtarzalna.
  Ręczne zbieranie dawałoby różnice wynikające z analityka, nie z konfiguracji. Skrypt zbiera wszystkie paczki
  przebiegu bez udziału człowieka.
- **X.3 jest krokiem procedury IR** (K.6): zabezpieczenie dowodów w kolejności ulotności, zanim ktoś usunie poda.
- **X.1 (checkpoint CRIU)** wymaga CRIU na węzłach (w labie niezainstalowanego) i obsługi checkpointu w runtime; to osobne zadanie,
  którego wynik (obraz pamięci) nie zmienia wyniku porównania faz. ⟦jeśli zrealizujemy: przenieść do nice-to-have⟧
- **X.2 (ślepy test)** wymaga osoby spoza zespołu; planujemy go jako dodatek ⟦jeśli zrealizujemy⟧.

### Co robi

`make triage NS=<namespace> POD=<pod>` ([triage.sh](../triage/triage.sh), [node-collect.sh](../triage/node-collect.sh)):

| Krok | Co zbiera | Dlaczego w tej kolejności |
|---|---|---|
| 10 | logi kontenerów (bieżące i poprzednie) | znikają razem z podem |
| 20 | specyfikacja i stan poda | jw. |
| 30 | węzeł (jako root, przez `limactl`/SSH): `crictl inspect`, procesy i połączenia kontenera, `/proc/<pid>/environ`, zapisywalna warstwa FS, logi z dysku, journal k3s, ostatnio zmienione pliki hosta | stan procesu ginie przy restarcie kontenera |
| 40 | eventy (TTL!), service account, RBAC, NetworkPolicy | eventy wygasają po 1 h |
| 50 | audit log, Falco, Tetragon (z dysku węzła), logi poda z odbiornika centralnego | najtrwalsze |

Właściwości, które mają znaczenie dla wartości dowodowej:
- **tylko odczyt**: żadnego `exec` do kontenera (atakujący mógł podmienić narzędzia w obrazie);
- **integralność**: SHA-256 każdego pliku i całego archiwum; każdy krok z kodem wyjścia w `collection.log`;
- **brak cichej utraty**: uszkodzone archiwum z węzła daje kod ≠ 0, a surowe bajty zostają w paczce; plik bez prawa
  odczytu nie przerywa pakowania; pod bez węzła (Pending) jest zapisany w metadanych i zbierany ze wszystkich węzłów;
- **ochrona paczki**: `umask 077`, bo paczka zawiera tokeny i environ z sekretami.

### Oś czasu

[timeline.py](../triage/timeline.py) składa jedną oś czasu z paczki (TSV lub SVG, pasy: audit, Falco, Tetragon,
eventy, host), z filtrami `--user` i `--since`, i podaje bilans: ile zdarzeń wybrano, ile pominięto i dlaczego.
Tokeny w opisach zdarzeń zastępuje znacznik `[pominięto token, N znaków]`, żeby rysunek do raportu nie wynosił poświadczeń.

### Testy

Testy działają bez klastra (`make test-unit`, uruchamiane w CI):
- [test_triage.sh](../tests/unit/test_triage.sh): 149 asercji na atrapach `kubectl` i `limactl`, m.in. pod usunięty,
  pod bez węzła, uszkodzone archiwum z węzła, plik z prawami 000, telemetria Tetragona i logi centralne;
  sprawdzane na macOS i na Ubuntu (GNU tar 1.35, użytkownik bez roota);
- [test_timeline.py](../tests/unit/test_timeline.py): 21 testów parsowania źródeł, zakresu, bilansu i maskowania tokenów.

Trzy błędy triage z pilotażu zostały najpierw odtworzone testem (16 nieudanych asercji), potem poprawione.

---

## 11. K.5 Rekomendowana konfiguracja forensic readiness

Szkic; pełny dokument: [forensic-readiness.md](forensic-readiness.md). Każda rekomendacja wskazuje dowód, który
zachowuje, koszt i sposób weryfikacji. Odnośniki do pomiaru uzupełnimy z pomiaru końcowego.

| # | Rekomendacja | Zachowuje | Koszt / ryzyko | Weryfikacja |
|---|---|---|---|---|
| R1 | Włączyć audit log API servera z polityką warstwową (sekcja 6) | kto, co, kiedy, skąd — jedyne źródło dla operacji API | w labie ~7 MB/h, ~6300 zdarzeń/h; log zawiera specyfikacje podów | `make test`; zdarzenie `create pods` scenariusza 1 |
| R2 | Sekrety tylko przez `secretKeyRef`/wolumeny; zakazać `env[].value` z sekretami (polityka admission) | to, że audit log nie staje się wyciekiem | brak | scenariusz 4: wariant 2 nie zostawia wartości |
| R3 | Wysyłać logi kontenerów, audit log i journal poza węzeł, z kontrolą integralności | logi po usunięciu poda i po utracie węzła | 29 MB w 80 min (lab), Fluent Bit 12–15 MiB RAM na węzeł | `collector.py verify`; scenariusz 3 po usunięciu |
| R4 | Telemetria runtime na węzłach z pełną wirtualizacją (eBPF, BTF); węzły w LXC jej nie uruchomią | procesy, pliki, połączenia w kontenerach | Falco 59–60 MiB, Tetragon 100 MiB RAM na węzeł | `make test`; reguły K.7 |
| R5 | Do forensics ślad procesów (Tetragon lub Falco z szerszymi regułami) z filtrem eksportu i zapisem na dysk węzła | odtworzenie poleceń atakującego | wolumen bez filtra (pilotaż: ~76 MB w kilka minut) | scenariusz 1 po usunięciu poda |
| R6 | Traktować audit log i telemetrię jak dane wrażliwe: dostęp, szyfrowanie, retencja | — | — | obecność tokenu Bearer i sekretu w telemetrii (pilotaż) |
| R7 | `event-ttl` ≥ 24 h albo eksport eventów | eventy po wygaśnięciu domyślnego TTL | nie mierzone (rozmiar bazy k3s) | sc. 1: faza A 0 eventów po 65 min, faza B 5 |
| R8 | Nie wyłączać w całości odczytów kont `system:nodes` w polityce audytu, tylko najgłośniejsze zasoby | nadużycie poświadczeń węzła | wolumen ⟦do zmierzenia⟧ | ⟦do zmierzenia⟧ |
| R9 | Synchronizacja czasu na węzłach i stacji analityka | korelacja źródeł na osi czasu | brak | znaczniki czasu w paczce |
| R10 | Least privilege RBAC dla SA; `automountServiceAccountToken: false` tam, gdzie zbędny | ogranicza skutki, nie dowody | brak | scenariusz 2 |

Rekomendacje R8 i część kosztów wymagają jeszcze pomiaru; nie podajemy wartości, których nie zmierzyliśmy.

---

## 12. K.6 Procedura IR

Szkic; pełny dokument krok po kroku: [ir-procedure.md](ir-procedure.md). Procedurę sprawdzimy na żywym scenariuszu
⟦do wykonania po pomiarze końcowym⟧.

| Krok | Cel | Polecenia | Czego nie robić |
|---|---|---|---|
| 0. Przygotowanie | dowody są zbierane, zanim coś się stanie | konfiguracja z sekcji 11; kubeconfig analityka; synchronizacja czasu | — |
| 1. Identyfikacja | pod, węzeł, tożsamość | alert Falco / Tetragon; w audit logu `user.username` i `user.extra` (nazwa poda tokenu SA) | — |
| 2. Zabezpieczenie | dowody w kolejności ulotności | `make triage NS=… POD=…`; sprawdzić sumy SHA-256 i `collection.log` | **nie** usuwać poda ani nie restartować węzła przed triage |
| 3. Izolacja | zatrzymać szkodę bez niszczenia dowodów | NetworkPolicy deny-all dla etykiet poda; `kubectl cordon` węzła; odebranie RoleBindingu SA i rotacja tokenu | nie skalować Deploymentu do 0 przed krokiem 2 |
| 4. Analiza | co się stało i od kiedy | `triage/timeline.py <paczka>`; korelacja audit logu z telemetrią po czasie i podzie | nie ufać narzędziom z obrazu kontenera |
| 5. Usunięcie i odtworzenie | usunąć przyczynę | usunąć workload, naprawić RBAC/politykę admission; przy ucieczce na węzeł odbudować węzeł | nie „czyścić” węzła po ucieczce, tylko go odtworzyć |
| 6. Wnioski | poprawić gotowość | luki z paczki → zmiany w sekcji 11 | — |

Kolejność kroków 2 i 3 to kompromis: izolacja sieciowa przed triage ogranicza szkodę, ale zmienia stan, który triage
zapisuje (połączenia). Procedura zaleca triage najpierw, chyba że trwa wyciek danych.

---

## 13. Ograniczenia

- **Jeden przebieg pomiarowy**, bez powtórzeń: czasy i wolumeny to pojedyncze pomiary.
- **Wolumen audit logu** (~7 MB/h) obejmuje aktywność labu w czasie pomiaru (scenariusze, triage, instalacje), nie stan spoczynku.
- **CPU koparki** nie jest zmierzone w pomiarze końcowym: `kubectl top` w kroku ataku nie miał jeszcze próbki dla nowego poda.
- **Lab**: 2 węzły, sieć host-only, pula koparki w klastrze. Prawdziwa koparka łączyłaby się na zewnątrz.
- **Falco i Tetragon działają jednocześnie**: narzut mierzony dla obu naraz; CPU i RAM każdego podaje osobno `kubectl top pods`.
- **Scenariusz 2**: `exec` administratora zastępuje RCE, więc w audit logu jest wpis, którego prawdziwy atak by nie zostawił.
- **Scenariusz 1**: ucieczka przez `nsenter` zostaje w cgroupie poda; ucieczki, które ją opuszczają, nie testowaliśmy.
- **Ścieżka libvirt** ⟦stan przebiegu na Linuksie⟧.

---

## 14. Sekcja AI

Źródło: [ai-log.md](ai-log.md), prowadzony na bieżąco.

### Do czego i jakimi narzędziami

| Narzędzie | Do czego |
|---|---|
| Claude Opus 5.5 (2026-11-11) | szkielet repozytorium, diagnoza ograniczeń VPS-a (LXC), konfiguracja Limy, zebranie logów z pierwszego uruchomienia |
| Claude Opus 4.8, Claude Code (2026-12-27) | scenariusze 2–4 (manifesty, `run.sh`), dwie reguły Falco, wpisy w macierzy i mapowaniu |
| Claude Opus 5.5, Claude Code (2026-12-28) | integracja gałęzi, poprawki eksperymentu, pilotaż obu faz na labie, Tetragon i logi centralne, oś czasu, poprawki triage z testami, orkiestracja pomiaru końcowego, szkic raportu |

⟦uzupełnić ai-log.md o wpisy z 2026-12-28 i z pracy Michała⟧

### Przypadki błędnych, nieoptymalnych lub niebezpiecznych propozycji

**Przypadek 1: sieć vzNAT „po prostu działa” (2026-11-11).** AI zaproponowało jedną sieć vzNAT do wszystkiego.
Na Macu zespołu NAT vmnet przepuszcza tylko ruch host↔VM. Pierwsza poprawka AI załatała objaw (internet przez `eth0`)
zamiast sprawdzić całą ścieżkę; agent k3s dalej nie łączył się z serwerem. Wykryte: wiszące `make up`,
`curl --interface` dla obu kart, `journalctl -u k3s-agent` (`failed to get CA certs`), `ping` VM→VM.
Poprawka: [D-002](decisions.md).

**Przypadek 2: reguła stratum, która nigdy nie zadziała (2026-12-27/28).** Reguła wygenerowana przez AI opierała się
na domyślnym makrze Falco `outbound`, które z definicji pomija adresy prywatne. Pula koparki w labie ma ClusterIP,
więc reguła nie mogła zadziałać, a opis scenariusza zapowiadał alert. Wykryte: w pilotażu fazy B brak alertu mimo
działającego połączenia na 3333; przyczyna wyszła z odczytu definicji makra `outbound` w regułach domyślnych.
Poprawka: własne makro (sekcja 8), sprawdzone `nc stratum-pool 3333` na klastrze. Lekcja: reguła bez testu, który ją
wyzwala, nie jest dowodem detekcji.

**Przypadek 3: hipoteza „Falco traci kontekst poda po nsenter” (opis scenariusza 1).** Opis scenariusza zapowiadał,
że po ucieczce działania atakującego będą procesami hosta bez kontekstu poda. Paczka z pilotażu pokazała co innego:
Falco i Tetragon oznaczały zdarzenia po ucieczce `pod=privesc`, bo przypisują proces do poda po cgroupie,
a `nsenter` jej nie zmienia. Wykryte: porównanie zapowiedzi z paczką dowodów. Poprawka: opis scenariusza
i luka w sekcji 7 opisują warunek, przy którym kontekst ginie (opuszczenie cgroupy), jako nietestowany.

**Przypadek 4 (nieoptymalny): Tetragon bez filtra eksportu (2026-12-28).** Konfiguracja przygotowana z AI eksportowała
wszystkie starty i końce procesów. Wolumen (~76 MB w kilka minut) powodował rotację i utratę zdarzeń scenariusza
z `kubectl logs`. Wykryte: liczenie typów zdarzeń w eksporcie (96% to procesy hosta). Poprawka: filtr eksportu
i zbieranie z dysku węzła (sekcja 9).

⟦wybrać do raportu co najmniej 2; resztę zostawić w ai-log.md⟧

### Co zespół zweryfikował samodzielnie i jak

⟦Do napisania przez zespół: tylko to, co zespół sprawdził sam, z opisem jak (np. przegląd PR-ów, ręczne
uruchomienie scenariusza, porównanie wpisu z paczką dowodów, ścieżka libvirt na Linuksie). Wpis z ai-log.md
o charakterystycznych cechach tekstów LLM można tu przenieść.⟧

---

## 15. Załącznik: jak odtworzyć wyniki

```bash
brew install lima kubectl helm             # macOS; Linux: README, sekcja libvirt
tools/final-experiment.sh --plan           # kroki i szacowany czas (~3 h), niczego nie zmienia
tools/final-experiment.sh --rebuild        # usuwa i odtwarza VM-ki k3s-server i k3s-agent-1
```

Wyniki trafiają do `evidence/koncowy-<czas UTC>/` (poza gitem, bo zawierają tokeny i sekrety).
Do raportu idą wyłącznie wycinki z zamaskowanymi poświadczeniami.
Pomiar końcowy w tym raporcie: `evidence/koncowy-20261228T225139Z/`, commit `14e5728`, 2 h 40 min
(2026-12-28 22:51:39 – 2026-12-29 01:32:04 UTC), 36 kroków z kodem 0, 22 paczki triage.
