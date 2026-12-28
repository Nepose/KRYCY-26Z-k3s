# Scenariusz 4: sekrety w zmiennych środowiskowych

| | |
|---|---|
| Wymagania | K.2, K.3 |
| ATT&CK for Containers | T1552 Unsecured Credentials (T1552.007 Container API) |
| Punkt startowy atakującego | prawo `get pods` w namespace albo dostęp do powłoki w kontenerze |
| Status | ☑ wykonanie (skrypt) ☐ faza A ☐ faza B ☐ wpis w macierzy dowodów |

## Wykonanie

```bash
export KUBECONFIG=$PWD/.kube/config
scenarios/04-env-secrets/run.sh          # deploy + read
# albo krok po kroku:
scenarios/04-env-secrets/run.sh deploy
scenarios/04-env-secrets/run.sh read
```

Porównujemy dwa warianty przekazania sekretu przez env:
1. **wariant 1 (antywzorzec)** — sekret wpisany wprost w `env[].value` w specyfikacji poda,
2. **wariant 2 (lepszy)** — sekret przez `env[].valueFrom.secretKeyRef`.

- [`attacker.yaml`](attacker.yaml) — konto atakującego `dev-viewer`: podgląd podów i `exec`, **bez** prawa do Secretów.
- [`secret.yaml`](secret.yaml) — Secret `api-credentials` (wartość DEMO) dla wariantu 2.
- [`pods.yaml`](pods.yaml) — pody `env-plain` i `env-secretref`.
- [`run.sh`](run.sh) — `read` pokazuje cztery drogi odczytu: spec poda (`get pod -o yaml`),
  `kubectl exec … env`, `/proc/1/environ` z wnętrza kontenera (wyzwala regułę Falco)
  oraz `/proc/<pid>/environ` z węzła (zdejmuje triage).

Namespace zmienia zmienna `NS` (domyślnie `secrets-demo`).

## Procedura pomiaru (obie fazy)

Zasady wspólne i kolejność faz: [scenarios/README.md](../README.md).

1. `scenarios/04-env-secrets/run.sh`: pody i odczyty.
2. `make triage NS=secrets-demo POD=env-plain` (i `POD=env-secretref`): pomiar 1, pody istnieją.
3. `scenarios/04-env-secrets/run.sh delete`: pody znikają (rutynowe działanie zespołu).
4. `make triage` dla obu podów jeszcze raz: pomiar 2, po usunięciu.
5. **Faza B — kluczowa obserwacja:** przeszukaj audit log węzła-serwera pod kątem wartości sekretu:
   ```bash
   # na serwerze: wariant 1 ZOSTAWIA wartość w logu, wariant 2 — nie
   grep -c 'demo-api-token-KRYCY-7f3c-DEMO' /var/lib/rancher/k3s/server/logs/audit.log
   ```
6. `run.sh clean`: dopiero po obu pomiarach.

## Obserwacje

### Faza A (domyślny k3s)
TODO (do uzupełnienia po przebiegu na Macu). Audit log wyłączony, więc odczyt specyfikacji poda
(`get pods`) nie zostawia śladu — nie wiadomo nawet, że ktoś pobierał spec. Wartość sekretu i tak
jest widoczna każdemu, kto ma `get pods` (wariant 1) albo powłokę w kontenerze (oba warianty).

### Faza B (forensic readiness)
TODO (do uzupełnienia po przebiegu na Macu). Oczekiwane:
- **Wariant 1 — audit log staje się wyciekiem.** `create pods` jest na poziomie RequestResponse
  ([polityka audytu, reguła 5](../../infra/config/phase-b/audit-policy.yaml)), więc do logu trafia
  cała specyfikacja poda **razem z wartością sekretu** w `env[].value`. Krok 5 procedury to pokazuje
  (`grep` znajduje token w `audit.log`). To mocny argument do rekomendacji (K.5): sekret w `env.value`
  wycieka nie tylko przez API, ale i do samego dziennika audytu.
- **Wariant 2 — czysto.** `create pods` zapisuje tylko `secretKeyRef`; wartość Secreta jest na
  poziomie Metadata ([reguła 2](../../infra/config/phase-b/audit-policy.yaml)), więc nie trafia do
  logu ani przy tworzeniu poda, ani przy odczycie Secreta.
- **Falco**: odczyt `/proc/1/environ` z wnętrza kontenera (droga 3 w `run.sh`) wyłapuje reguła
  `KRYCY Odczyt zmiennych środowiskowych procesu` (T1552, WARNING) — kradzież env głównego procesu
  w przejętym kontenerze. Samo `kubectl exec … env` (droga 2) tej reguły nie wyzwala: `env` wypisuje
  własne środowisko i nie czyta `/proc`.
- **audit log**: oba `kubectl exec` jako `pods/exec`, z poleceniem w `requestURI` (`?command=…`).

## Luki widoczności
- Odczyt przez `get pods` jest w audit logu (faza B), ale tylko jako „ktoś pobrał spec poda” —
  **bez informacji, że chodziło o sekret**; przy wariancie 1 wartość i tak już wyciekła do logu.
- `kubectl exec … env` to w audit logu `pods/exec` na poziomie Metadata. Polecenie **jest** widoczne
  w `requestURI` (`?command=env`), ale jego **wynik** (wartość sekretu) nie. Przy interaktywnej powłoce
  (`exec -it … sh`) widać tylko `command=sh`; tego, co wpisano później, w audit logu nie ma.
- Odczyt `/proc/<pid>/environ` z węzła (np. po ucieczce ze scenariusza 1) jest poza API, a reguła
  projektu też go nie zgłosi, bo ma warunek `container` (proces hosta go nie spełnia).

## Metoda zebrania
`make triage` zdejmuje specyfikację poda (`20-pod/pod.yaml` — przy wariancie 1 z wartością sekretu)
oraz `30-node/container-*-environ.txt` (zmienne środowiskowe procesu głównego, z węzła — oba
warianty). W fazie B dochodzi wycinek audit logu (create pods). **Uwaga:** paczka dowodów sama
zawiera wtedy sekret — traktować jak materiał wrażliwy. Wynik zbiorczy:
[docs/evidence-matrix.md](../../docs/evidence-matrix.md).
