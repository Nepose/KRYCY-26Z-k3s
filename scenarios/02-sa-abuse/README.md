# Scenariusz 2: nadużycie service account

| | |
|---|---|
| Wymagania | K.2, K.3 |
| ATT&CK for Containers | T1528 Steal Application Access Token, T1613 Container and Resource Discovery |
| Punkt startowy atakującego | RCE w aplikacji działającej w podzie `webapp` jako `web-sa` z nadmiarowym RoleBindingiem (odczyt Secretów + tworzenie podów) |
| Status | ☑ wykonanie (skrypt) ☑ faza A ☑ faza B ☑ wpis w macierzy dowodów (pomiar końcowy) |

## Wykonanie

```bash
export KUBECONFIG=$PWD/.kube/config
scenarios/02-sa-abuse/run.sh             # deploy + abuse
# albo krok po kroku:
scenarios/02-sa-abuse/run.sh deploy
scenarios/02-sa-abuse/run.sh abuse
```

- [`sa-rbac.yaml`](sa-rbac.yaml) — `web-sa` + celowo nadmiarowy `Role`/`RoleBinding` (odczyt Secretów,
  rozpoznanie i tworzenie podów). To antywzorzec RBAC, który czyni token SA wartościowym łupem.
- [`secret.yaml`](secret.yaml) — `db-credentials`: łup (wartości DEMO, nie prawdziwe poświadczenia).
- [`pod.yaml`](pod.yaml) — aplikacja `webapp` z tokenem `web-sa` zamontowanym domyślnie.
- [`run.sh`](run.sh) — z wnętrza poda (symulacja RCE): odczyt
  `/var/run/secrets/kubernetes.io/serviceaccount/token`, a następnie busyboxowym `wget` z tym tokenem:
  `SelfSubjectRulesReview` (rozpoznanie własnych uprawnień), lista podów, odczyt sekretu.

Namespace, nazwę poda i SA można zmienić zmiennymi `NS`, `POD`, `SA`.

## Procedura pomiaru (obie fazy)

Zasady wspólne i kolejność faz: [scenarios/README.md](../README.md).

1. `scenarios/02-sa-abuse/run.sh`: atak.
2. `make triage NS=apps POD=webapp`: pomiar 1, pod istnieje.
3. `scenarios/02-sa-abuse/run.sh delete`: pod znika (rutynowy restart, zespół nie wie o incydencie).
4. `make triage NS=apps POD=webapp`: pomiar 2, po usunięciu.
5. `run.sh clean`: dopiero po obu pomiarach.

## Obserwacje

Źródło: pomiar końcowy `evidence/koncowy-20261228T225139Z/` (commit `14e5728`). Zestawienie wszystkich scenariuszy: [docs/evidence-matrix.md](../../docs/evidence-matrix.md).

### Faza A (domyślny k3s)
- **Przed usunięciem** (`20261228T225308Z_apps_webapp`): spec poda, SA `web-sa` i nadmiarowy RoleBinding (pokazuje, *dlaczego*
  token był groźny), kontener z `sleep`. Użycie tokenu i odczyt sekretu: **brak śladu**.
- **Po usunięciu** (`20261228T225641Z_apps_webapp`): 6 eventów cyklu życia poda i linie journala. O ataku nic.

### Faza B (forensic readiness)
- **Przed i po usunięciu** (`20261229T001347Z_apps_webapp`, `20261229T001720Z_apps_webapp`):
  - **audit log**: `system:serviceaccount:apps:web-sa`, `userAgent` Wget, `user.extra["authentication.kubernetes.io/pod-name"]`
    = `webapp`: `create selfsubjectrulesreviews` (Request), `list pods`, `get secrets db-credentials` (Metadata).
    Wartość sekretu w audit logu: 0 wystąpień. `sourceIPs` to adres węzła `192.168.104.3`, nie poda;
  - **Falco**: `KRYCY Odczyt tokenu ServiceAccount przez narzędzie powłoki` (`cat`) i 3 × `Contact K8S API Server From Container`;
    `proc.cmdline` tych alertów zawiera **pełny token Bearer**;
  - **Tetragon**: `fd_install` tokenu, 14 uruchomień procesów (`cat`, 3 × `wget` …); argumenty `wget` zawierają ten sam token.
- `pods/exec` administratora o 00:13:21 to zastępstwo RCE (ślad labu, nie atakującego).

## Luki widoczności
- Odczyt tokenu z zamontowanego wolumenu to zwykły odczyt pliku — bez Falco (faza A) nie zostawia
  śladu. Aplikacje normalnie czytają swój token, więc nawet w fazie B reguła generuje szum: rozróżnia
  nie *fakt* odczytu, tylko *narzędzie* (interaktywne `cat`/`curl` zamiast biblioteki klienta k8s).
- Audit log pokazuje, że SA pobrał Secret, ale (poziom Metadata) **nie pokazuje jego wartości** —
  dobrze dla ochrony sekretu, ale analityk nie wie z samego logu, *co* wyciekło.
- Token jest ważny do wygaśnięcia (projected token: ~1 h) i działa z dowolnego miejsca. W labie `sourceIPs`
  żądań z poda to adres węzła (`192.168.104.3`), nie poda; poda wskazuje `user.extra` z nazwą poda, do którego
  token wydano — ale ono mówi, *czyj* to token, a nie *skąd* go użyto.

## Metoda zebrania
`make triage NS=apps POD=webapp` zbiera m.in. kontekst RBAC (ServiceAccount, RoleBindings,
ClusterRoleBindings — pokazuje *dlaczego* token miał za dużo praw), logi i spec poda oraz —
w fazie B — wycinek audit logu (żądania `web-sa`) i zdarzeń Falco. Wynik zbiorczy:
[docs/evidence-matrix.md](../../docs/evidence-matrix.md).
