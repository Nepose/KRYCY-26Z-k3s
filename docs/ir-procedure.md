# Procedura IR dla klastra k3s (K.6)

Procedura reagowania na incydent w pojedynczym podzie klastra k3s: od alertu do odtworzenia i wniosków.
Każdy krok ma **cel**, **polecenia** (z narzędzi tego repo), **co zostaje zabezpieczone** i **czego nie robić**.
Zakłada konfigurację forensic readiness z [forensic-readiness.md](forensic-readiness.md) (faza B labu);
w domyślnym k3s krok 2 jest jedyną szansą na dowody.

Procedurę sprawdziliśmy na żywym scenariuszu 3 (kryptokoparka) 2026-12-29: sekcja
[Sprawdzenie na żywym scenariuszu](#sprawdzenie-na-żywym-scenariuszu-2026-12-29), pełny zapis
[docs/logs/20261229-091820_ir-cwiczenie.log](logs/20261229-091820_ir-cwiczenie.log).

**Zasada nadrzędna: najpierw zabezpieczyć, potem zmieniać.** Każde polecenie, które usuwa albo restartuje pod
(`kubectl delete`, `rollout restart`, skalowanie do 0, `drain`), niszczy procesy, gniazda, zapisywalną warstwę FS
i logi kontenera. W fazie A niszczy też jedyny ślad tego, co robił atakujący.

```mermaid
flowchart LR
  A["1. Identyfikacja<br/>alert → pod, węzeł, tożsamość"] --> B["2. Zabezpieczenie<br/>make triage"]
  B --> C["3. Izolacja<br/>NetworkPolicy, RBAC, cordon"]
  C --> D["4. Analiza<br/>timeline.py"]
  D --> E["5. Usunięcie<br/>i odtworzenie"]
  E --> F["6. Wnioski"]
  A -. "trwa wyciek danych" .-> C
```

## 0. Przygotowanie (przed incydentem)

| Co | Jak w labie |
|---|---|
| Źródła dowodów włączone zawczasu | `make phase-b falco tetragon central-log` ([forensic-readiness.md](forensic-readiness.md)) |
| Dostęp analityka: kubeconfig z prawem odczytu w klastrze i dostęp do węzłów | `.kube/config` (admin labu), `limactl shell` / ssh (`TRANSPORT`) |
| Narzędzia na stacji analityka, nie w obrazie kontenera | `triage/triage.sh`, `triage/timeline.py`, `kubectl`, `jq` |
| Miejsce na dowody poza klastrem, z ograniczonym dostępem | `evidence/` (poza gitem, prawa 0700/0600) |
| Synchronizacja czasu na węzłach i stacji | NTP (sprawdzone `timedatectl` na obu węzłach) |
| Wzory działań izolujących | NetworkPolicy z kroku 3 |
| Notatki z incydentu: kto, co, kiedy (UTC) | zapis poleceń analityka; potrzebny, bo działania analityka też są w audit logu |

## 1. Identyfikacja

**Cel:** ustalić pod, namespace, węzeł, właściciela poda (Deployment, Job…) i tożsamość, która go utworzyła.

```bash
export KUBECONFIG=$PWD/.kube/config
# alerty Falco z ostatnich 10 min (priorytet Warning i wyżej)
kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --since=10m --prefix \
  | grep -E '"priority":"(Critical|Error|Warning)"'
kubectl get pod -n <ns> <pod> -o wide
kubectl get pod -n <ns> <pod> \
  -o jsonpath='{.metadata.ownerReferences[0].kind}/{.metadata.ownerReferences[0].name} sa={.spec.serviceAccountName} image={.spec.containers[0].image}{"\n"}'
```

- Źródła alertu: Falco (`k8s.ns.name`, `k8s.pod.name`, `proc.*`), Tetragon (`process.pod`), audit log.
- Tożsamość atakującego (kto utworzył workload) bierzemy z audit logu w paczce z kroku 2: nie trzeba na nią czekać,
  żeby zabezpieczyć dowody.
- **Nie robić:** `kubectl exec` do podejrzanego kontenera (zmienia stan, narzędzia w obrazie mogą być podmienione).

## 2. Zabezpieczenie dowodów (kolejność ulotności)

**Cel:** zapisać stan poda, zanim zniknie.

```bash
make triage NS=<ns> POD=<pod>            # albo triage/triage.sh -n <ns> -p <pod> [-o <katalog>]
shasum -a 256 -c evidence/<paczka>.tar.gz.sha256
awk -F'\t' '$2!="rc=0"' evidence/<paczka>/collection.log   # kroki, które się nie udały
```

[triage.sh](../triage/triage.sh) tylko czyta (bez `exec` do kontenera) i zbiera, od najbardziej ulotnych:

| Krok | Co | Dlaczego w tej kolejności |
|---|---|---|
| 10 | logi kontenerów (bieżące i poprzednie) | znikają razem z podem |
| 20 | specyfikacja i stan poda | znika z podem |
| 30 | z węzła: `crictl inspect`, procesy, gniazda, environ, zapisywalna warstwa FS, logi z dysku, journal k3s, ostatnio zmienione pliki hosta | stan procesu i FS istnieje tylko, póki działa kontener |
| 40 | eventy (TTL!), ServiceAccount, RBAC, NetworkPolicy | eventy wygasają (1 h / 24 h); RBAC zmieni krok 3 |
| 50 | audit log (bieżący i zrotowane), Falco i Tetragon z węzła poda, logi centralne poda i stan łańcucha sum | najtrwalsze, ale rotują |

Na końcu `SHA256SUMS` dla każdego pliku i suma archiwum. Jeśli poda już nie ma, skrypt zbiera to, co zostało, ze
wszystkich węzłów (nie wiadomo, gdzie działał).

**Zabezpieczone:** paczka `evidence/<czas>_<ns>_<pod>.tar.gz` z sumą. Sumę archiwum zapisać w notatkach z incydentu.
**Nie robić:** usuwać poda, restartować węzła ani skalować workloadu przed końcem tego kroku.

## 3. Izolacja (bez niszczenia dowodów)

**Cel:** zatrzymać szkodę, nie zmieniając tego, co jeszcze trzeba zebrać.

Kolejność kroków 2 i 3 to kompromis: izolacja przed triage ogranicza szkodę, ale zmienia stan, który triage zapisuje
(połączenia, RBAC). Domyślnie triage idzie pierwszy (w labie trwa kilka sekund); izolacja pierwsza tylko wtedy,
gdy trwa wyciek danych albo atak na inne systemy.

```bash
# a) izolacja sieciowa poda (deny-all, ingress i egress) po etykietach z kroku 1
kubectl apply -f - <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: ir-izolacja, namespace: <ns> }
spec:
  podSelector: { matchLabels: { app: <etykieta> } }
  policyTypes: ["Ingress", "Egress"]
EOF
# b) odebranie uprawnień tożsamości atakującego (kopia przed usunięciem)
kubectl get rolebinding -n <ns> <rb> -o yaml > evidence/<incydent>-rolebinding.yaml
kubectl delete rolebinding -n <ns> <rb>
kubectl auth can-i create deployments -n <ns> --as=system:serviceaccount:<ns>:<sa>   # oczekiwane: no
# c) tylko przy podejrzeniu ucieczki na węzeł (scenariusz 1): nowe pody nie trafią na ten węzeł
kubectl cordon <węzeł>
```

Granice izolacji (zmierzone w ćwiczeniu):
- **NetworkPolicy nie przerywa istniejących połączeń.** kube-router w k3s akceptuje ruch `RELATED,ESTABLISHED`
  przed regułami polityki; połączenie koparki z pulą zostało `ESTAB` po nałożeniu deny-all. Przerwać je można
  dopiero usuwając pod (krok 5) albo wpisy conntrack na węźle.
- **Nowy pod jest chroniony z opóźnieniem.** Pod z pasującą etykietą uruchomiony po nałożeniu polityki miał w chwili
  startu działający DNS, 20 s później już nie. Restart poda przez kontroler daje krótkie okno.
- **Usunięcie RoleBindingu działa od razu**, ale token atakującego pozostaje ważny (zwraca 403, nie 401) do usunięcia
  ServiceAccount albo wygaśnięcia tokenu. Jeśli to samo konto ma inne powiązania, `can-i` je pokaże.

**Nie robić:** `kubectl drain` (usuwa pody, czyli dowody); skalować workloadu do 0 przed krokiem 2.

## 4. Analiza

**Cel:** ustalić, co się stało, od kiedy i w jakim zakresie.

```bash
python3 triage/timeline.py evidence/<paczka> --ns <ns> --since <ISO> --format md     # albo --format svg
python3 triage/timeline.py evidence/<paczka> --user <fragment tożsamości> --since <ISO> --until <ISO>
# zakres działań tożsamości atakującego w całym zachowanym audit logu, nie tylko w oknie incydentu
zcat evidence/<paczka>/50-telemetry/audit.log.gz | jq -rc \
  'select(.user.username=="system:serviceaccount:<ns>:<sa>") | [.requestReceivedTimestamp, .user.uid, .verb, .objectRef.resource, .objectRef.name, .responseStatus.code] | @tsv'
```

- [timeline.py](../triage/timeline.py) układa audit log, eventy, Falco, Tetragon i zmiany plików hosta na jednej osi
  i maskuje tokeny oraz wartości `env` (oryginały zostają w paczce).
- Pytania: kto (konto, `user.uid`, token JTI, adres), jak dostał uprawnienia (adnotacja
  `authorization.k8s.io/reason`), co uruchomił (Tetragon `process_exec`), z czym się łączył (Falco, Tetragon `tcp_connect`,
  gniazda z kroku 30), co zostawił (warstwa FS), czy działał gdzie indziej (zakres w audit logu).
- Działania analityka (np. `get pods`, `pods/log` z konta admina) też są w audit logu; oddziela się je dzięki
  notatkom z kroku 0.
- Ta sama nazwa konta to nie zawsze to samo konto: ServiceAccount utworzony od nowa ma inny `user.uid`.
- **Nie robić:** analizować na węźle ani w kontenerze narzędziami z obrazu; nie ufać `kubectl top` jako dowodowi
  (metryki nie są przechowywane).

## 5. Usunięcie zagrożenia i odtworzenie

**Cel:** usunąć przyczynę i wrócić do znanego stanu.

```bash
kubectl delete deployment -n <ns> <workload>           # usuwa też istniejące połączenia poda
kubectl delete serviceaccount -n <ns> <sa>             # unieważnia tokeny związane z tym kontem (401)
kubectl get all,networkpolicy,role,rolebinding,sa -n <ns>
kubectl top node                                       # po ~1 min: zużycie CPU wróciło do normy?
python3 detection/central-log/collector.py verify --live --dir <katalog odbiornika>
```

- Po ucieczce na węzeł (scenariusz 1): węzła nie „czyścimy”, tylko go odtwarzamy (`kubectl drain` po zebraniu dowodów,
  nowa VM-ka, `make up` / dołączenie agenta).
- Naprawić przyczynę: RBAC (kto dał prawo tworzenia podów/Deploymentów), Pod Security Admission, sekrety w `env`
  (R2, R12 w [forensic-readiness.md](forensic-readiness.md)); zrotować sekrety, które atakujący mógł przeczytać.
- Usunięcie poda może trwać do końca okresu łaski (domyślnie 30 s), gdy proces PID 1 nie obsługuje SIGTERM
  (w ćwiczeniu: `sh` koparki, ~30 s); do tego czasu proces działa.

## 6. Wnioski

**Cel:** poprawić gotowość. Dla każdej luki z paczki (krok w `collection.log` z kodem ≠ 0, brak źródła, sekret
w telemetrii) zapisać zmianę w [forensic-readiness.md](forensic-readiness.md) albo w procedurze. Wnioski z ćwiczenia: niżej.

## Sprawdzenie na żywym scenariuszu (2026-12-29)

Scenariusz 3 (kryptokoparka) w fazie B, na labie po pomiarze końcowym (Falco, Tetragon i logi centralne włączone).
Atak uruchomił `scenarios/03-cryptominer/run.sh setup` i `deploy` (bez `observe`, który robi `exec` do poda);
procedurę wykonywaliśmy tylko na podstawie tego, co widzi analityk. Pełny zapis poleceń i wyników:
[20261229-091820_ir-cwiczenie.log](logs/20261229-091820_ir-cwiczenie.log). Paczki: `evidence/ir-drill-20261229T081820Z/`
(poza gitem).

| Czas (UTC) | Krok | Co się stało |
|---|---|---|
| 08:18:33 | atak | `system:serviceaccount:mining-sim:ci-deployer` tworzy Deployment `xmrig` (z 192.168.64.1) |
| 08:18:34 | detekcja | Falco: `Drop and execute new binary in container` (Critical, `kdevtmpfsi`) i `KRYCY Połączenie na port stratum` (Warning), w tej samej milisekundzie co event `Started` kontenera |
| 08:19:44 | 1 | alerty wskazują `mining-sim/xmrig-7dff659fcd-x4bmm` na `k3s-agent-1`, właściciel ReplicaSet `xmrig-7dff659fcd`; `kubectl top`: 1000m CPU |
| 08:19:55–58 | 2 | triage w 3 s, suma archiwum OK; 19 kroków, jeden z kodem ≠ 0 (`xmrig.previous.log`: kontener się nie restartował, oczekiwane) |
| 08:20:07 | 2 → 3 | z audit logu paczki: Deployment utworzyło `ci-deployer` (RoleBinding `ci-deployer`); ten sam login utworzył i usunął `xmrig` o 00:17 (pozostałość pomiaru końcowego), ale z innym `user.uid`, czyli innym kontem |
| 08:20:37 | 3 | NetworkPolicy deny-all dla `app=xmrig`; RoleBinding zapisany i usunięty; `can-i` → `no`; token atakującego → 403 |
| 08:21:50 | 3 (weryfikacja) | druga paczka: połączenie `nc` do puli nadal `ESTAB`, procesy koparki działają; Tetragon i Falco bez nowych połączeń (nie było zerwania) |
| 08:22:13 | 3 (weryfikacja) | reguły kube-router na węźle: `RELATED,ESTABLISHED -j ACCEPT` przed regułami polityki |
| 08:23:21 | 3 (weryfikacja) | pod testowy z etykietą `app=xmrig`: DNS działa w chwili startu, po 20 s nie; pod kontrolny bez etykiety: działa w obu próbach |
| 08:24:16 | 4 | oś czasu z paczki 1: 95 zdarzeń audit, 2 Falco, 12 Tetragon, 12 eventów; ciąg: wydanie tokenu (JTI 55a2b52b) → `create deployments xmrig` z tym tokenem → `cp busybox /tmp/kdevtmpfsi` → uruchomienie → `nslookup` → `nc :3333` |
| 08:24:45 | 5 | zakres: tożsamość od 08:18 zrobiła tylko `create`/`get`/`watch` na `xmrig` i jedno odrzucone `get namespaces` (403); Deployment usunięty, pod zniknął po ~30 s; ServiceAccount usunięty, token → 401 |
| 08:25 | 5 | logi centralne po usunięciu poda: linia startu koparki zachowana; łańcuch: 409 porcji, 0 błędów |
| 08:26:30 | 5 | CPU agenta 1020m → 61m; brak nowych alertów; namespace usunięty o 08:27:12 |

**Wnioski z ćwiczenia (wprowadzone do procedury wyżej):**
1. NetworkPolicy deny-all nie przerwała istniejącego połączenia z pulą; izolacja sieciowa chroni tylko przed nowymi
   połączeniami. Dopisane do kroku 3 i do R11 w [forensic-readiness.md](forensic-readiness.md).
2. Po usunięciu RoleBindingu token atakującego dalej uwierzytelnia (403), dopiero usunięcie ServiceAccount daje 401.
   Dopisane do kroków 3 i 5.
3. Zakres działań tożsamości trzeba sprawdzać w całym zachowanym audit logu i porównywać `user.uid`, nie tylko nazwę.
   Dopisane do kroku 4.
4. Działania analityka (z konta admina) są w tym samym audit logu co działania atakującego. Dopisane do kroków 0 i 4.
5. Pod koparki działał jeszcze ~30 s po `kubectl delete` (okres łaski). Dopisane do kroku 5.

**Błędy w samym ćwiczeniu.** Dwie pierwsze próby sprawdzenia, czy NetworkPolicy blokuje nowe połączenia, były
nieważne, bo zawiodła też próba kontrolna: fałszywa pula przyjmuje tylko jednego klienta naraz (zajętego przez koparkę),
a `nslookup` z busyboxa zwraca kod 1 dla krótkiej nazwy z powodu odpowiedzi NXDOMAIN dla domen z `search`. Ważna jest
trzecia próba (pełna nazwa DNS, pod kontrolny bez etykiety). Wszystkie trzy są w zapisie.

**Ograniczenia.** Jeden scenariusz, jeden przebieg; analityk znał lab (choć nie korzystał z wiedzy o ataku);
scenariusze 1, 2 i 4 procedurą nie były ćwiczone, a krok `cordon` nie był potrzebny.
