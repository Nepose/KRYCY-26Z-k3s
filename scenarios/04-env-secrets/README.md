# Scenariusz 4: sekrety w zmiennych środowiskowych

| | |
|---|---|
| Wymagania | K.2, K.3 |
| ATT&CK for Containers | T1552 Unsecured Credentials: T1552.007 Container API (spec poda przez API), T1552.001 Credentials In Files (`/proc/<pid>/environ`) |
| Punkt startowy atakującego | prawo `get pods` w namespace albo dostęp do powłoki w kontenerze |
| Status | ☑ wykonanie (skrypt) ☑ faza A ☑ faza B ☑ wpis w macierzy dowodów (pomiar końcowy) |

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

Źródło: pomiar końcowy `evidence/koncowy-20261228T225139Z/` (commit `14e5728`). Zestawienie wszystkich scenariuszy: [docs/evidence-matrix.md](../../docs/evidence-matrix.md).

### Faza A (domyślny k3s)
- **Przed usunięciem** (`20261228T230157Z_secrets-demo_env-plain`, `…230159Z_secrets-demo_env-secretref`): wartość z `env-plain`
  jest w `pod.yaml`, `describe.txt`, environ i `crictl inspect`; z `env-secretref` tylko w environ i `crictl inspect`.
  Odczyt przez `dev-viewer`: **brak śladu**.
- **Po usunięciu** (`…230531Z_…env-plain`, `…230533Z_…env-secretref`): eventy cyklu życia; wartość i ślad odczytu zniknęły.

### Faza B (forensic readiness)
- **Przed i po usunięciu** (`20261229T002237Z_…`, `…002239Z_…`, `…002612Z_…`, `…002614Z_…`):
  - **audit log**: `dev-viewer` (`get pods`, 4 sesje `pods/exec`, każda jako 2 wpisy: początek i koniec) z poleceniami `env` i `sh -c cat /proc/1/environ | …` w `requestURI`;
    wyniku poleceń nie ma;
  - **wariant 1: audit log staje się wyciekiem** — wartość z `env-plain` w 3 zdarzeniach (8 wystąpień): `create pods`
    (żądanie i odpowiedź), `delete pods` administratora i `delete pods` węzła (odpowiedź);
  - **wariant 2: czysto** — wartość z `env-secretref` w audit logu: 0 wystąpień;
  - **Falco**: `KRYCY Odczyt zmiennych środowiskowych procesu` w obu podach (`cat /proc/1/environ`); `exec … env` reguły nie wyzwala;
  - **Tetragon**: `fd_install` `/proc/1/environ` w obu podach.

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
