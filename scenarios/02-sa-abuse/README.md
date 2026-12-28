# Scenariusz 2: nadużycie service account

| | |
|---|---|
| Wymagania | K.2, K.3 |
| ATT&CK for Containers | T1528 Steal Application Access Token, T1613 Container and Resource Discovery |
| Punkt startowy atakującego | RCE w aplikacji działającej w podzie `webapp` jako `web-sa` z nadmiarowym RoleBindingiem (odczyt Secretów + tworzenie podów) |
| Status | ☑ wykonanie (skrypt) ☐ faza A ☐ faza B ☐ wpis w macierzy dowodów |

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

### Faza A (domyślny k3s)
TODO (do uzupełnienia po przebiegu na Macu). Hipoteza do sprawdzenia: działania przez API są
praktycznie niewidoczne — audit log wyłączony, więc **nie ma śladu**, że token SA został użyty,
czyje były zapytania ani że pobrano sekret. Bez Falco odczyt tokenu w kontenerze też nie zostawia
śladu. Jedyne, co zostaje: logi kontenera (jeśli aplikacja cokolwiek loguje) i — do czasu usunięcia
poda — jego stan na węźle. Czyli: kradzież tokenu i sekretu jest w fazie A niemal niewidoczna.

### Faza B (forensic readiness)
TODO (do uzupełnienia po przebiegu na Macu). Oczekiwane:
- **audit log API servera**: żądania z `user.username = system:serviceaccount:apps:web-sa`,
  `sourceIPs` = adres poda, `userAgent` busyboxowego wgeta. Widać `create selfsubjectrulesreviews`
  (poziom Request → zapisany jest namespace, o który pytał atakujący; por.
  [przykładowe zdarzenie](../../docs/logs/sample-audit-selfsubjectrulesreview.json)),
  `get/list pods` i `get secrets/db-credentials` (poziom Metadata — **wartość sekretu NIE trafia do
  logu**, polityka audytu trzyma Secrety na poziomie Metadata, żeby log sam nie stał się wyciekiem).
- **Falco**: reguła `KRYCY Odczyt tokenu ServiceAccount przez narzędzie powłoki` (T1528, WARNING)
  na moment `cat …/serviceaccount/token`; por. [przykładowe zdarzenie](../../docs/logs/sample-falco-sa-token-read.json).

## Luki widoczności
- Odczyt tokenu z zamontowanego wolumenu to zwykły odczyt pliku — bez Falco (faza A) nie zostawia
  śladu. Aplikacje normalnie czytają swój token, więc nawet w fazie B reguła generuje szum: rozróżnia
  nie *fakt* odczytu, tylko *narzędzie* (interaktywne `cat`/`curl` zamiast biblioteki klienta k8s).
- Audit log pokazuje, że SA pobrał Secret, ale (poziom Metadata) **nie pokazuje jego wartości** —
  dobrze dla ochrony sekretu, ale analityk nie wie z samego logu, *co* wyciekło.
- Token jest ważny do wygaśnięcia (projected token: ~1 h) i działa z dowolnego miejsca — audit log
  łączy jego użycie tylko przez `sourceIPs`, które przy NAT/CNI bywa adresem poda, nie atakującego.

## Metoda zebrania
`make triage NS=apps POD=webapp` zbiera m.in. kontekst RBAC (ServiceAccount, RoleBindings,
ClusterRoleBindings — pokazuje *dlaczego* token miał za dużo praw), logi i spec poda oraz —
w fazie B — wycinek audit logu (żądania `web-sa`) i zdarzeń Falco. Wynik zbiorczy:
[docs/evidence-matrix.md](../../docs/evidence-matrix.md).
