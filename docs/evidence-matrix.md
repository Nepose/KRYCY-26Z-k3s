# Macierz dowodów (K.3)

Główny wynik badania: dla każdego scenariusza, jakie dowody są dostępne w fazie A (domyślny k3s)
i w fazie B (forensic readiness), czego nie widać i jak to zebrać.

**Źródło danych:** wyłącznie pomiar końcowy `evidence/koncowy-20261228T225139Z/` (commit `14e5728`,
2026-12-28 22:51 – 2026-12-29 01:32 UTC, [protokół](experiment-protocol.md)). Wszystkie 36 kroków zakończyły się kodem 0.
Paczki są poza gitem (zawierają tokeny i sekrety); w tabelach podajemy ich nazwy, bez przedrostka `evidence/`.

Legenda: ✅ dostępne · ⚠️ częściowo · ❌ brak. „Przed” i „po” odnoszą się do usunięcia poda; pomiar „po” 180 s od usunięcia,
w scenariuszu 1 także po 3900 s.

## Paczki pomiaru końcowego

| Scenariusz | Faza A: przed | Faza A: po | Faza B: przed | Faza B: po |
|---|---|---|---|---|
| 1 | `20261228T230607Z_dev_privesc` | `20261228T230910Z_dev_privesc` (180 s), `20261229T001110Z_dev_privesc` (3900 s) | `20261229T002650Z_dev_privesc` | `20261229T002954Z_dev_privesc` (180 s), `20261229T013154Z_dev_privesc` (3900 s) |
| 2 | `20261228T225308Z_apps_webapp` | `20261228T225641Z_apps_webapp` | `20261229T001347Z_apps_webapp` | `20261229T001720Z_apps_webapp` |
| 3 | `20261228T225714Z_mining-sim_xmrig-7dff659fcd-gwkk6` | `20261228T230047Z_mining-sim_xmrig-7dff659fcd-gwkk6` | `20261229T001753Z_mining-sim_xmrig-7dff659fcd-cmb97` | `20261229T002126Z_mining-sim_xmrig-7dff659fcd-cmb97` |
| 4 | `20261228T230157Z_secrets-demo_env-plain`, `…230159Z_secrets-demo_env-secretref` | `20261228T230531Z_…env-plain`, `…230533Z_…env-secretref` | `20261229T002237Z_…env-plain`, `…002239Z_…env-secretref` | `20261229T002612Z_…env-plain`, `…002614Z_…env-secretref` |

## Źródła dowodów: co je zachowuje, a co niszczy

| Źródło | Faza A | Faza B | Ginie, gdy… (zaobserwowane) |
|---|---|---|---|
| Audit log API servera | ❌ wyłączony | ✅ cały przebieg fazy B (9305 zdarzeń, 10,8 MB w 80 min) | nie zaobserwowano utraty; rotacja 30 dni / 10 × 100 MB |
| Eventy Kubernetesa | ⚠️ 1 h | ⚠️ 24 h | sc. 1, faza A: 5 eventów po 180 s, **0 po 65 min**; faza B: 5 po 65 min |
| Logi kontenera (`/var/log/pods`) | ⚠️ | ⚠️ | usunięcie poda: katalog logów znika (sc. 3: 81 B logu przed, nic po) |
| Logi kontenera poza węzłem (Fluent Bit) | ❌ | ✅ | sc. 3, faza B: linia logu koparki odzyskana po usunięciu poda |
| Zapisywalna warstwa FS kontenera | ⚠️ | ⚠️ | usunięcie poda (sc. 3: binarka 1 119 808 B i `config.json` tylko „przed”) |
| Procesy i gniazda (węzeł) | ⚠️ | ⚠️ | usunięcie poda (sc. 3: `kdevtmpfsi`, `nc` i połączenie na :3333 tylko „przed”) |
| Falco (alerty) | ❌ | ✅ | nie zaobserwowano utraty w czasie przebiegu (log poda Falco) |
| Tetragon (plik eksportu na węźle) | ❌ | ✅ | nie zaobserwowano; 2,5 MB (serwer) i 4,1 MB (agent) w 80 min, rotacja 5 × 50 MB |
| Journal k3s na węźle | ✅ | ✅ | nie zaobserwowano; mówi, że pod istniał, nie kto go uruchomił |
| Pliki hosta (marker ucieczki) | ✅ | ✅ | nie zaobserwowano; plik bez informacji, kto go zapisał |
| Pamięć procesu | ❌ | ❌ | nie zbierana w żadnej fazie (X.1 poza zakresem) |

## Wyniki pomiarów

Czy paczka zawiera ślad ataku i czy wskazuje atakującego (tożsamość z tabeli w [scenarios/README.md](../scenarios/README.md)).

| Scenariusz | Faza A, przed | Faza A, po | Faza B, przed | Faza B, po |
|---|---|---|---|---|
| 1. Privileged pod → host | ⚠️ spec poda (`privileged`, `hostPID`), marker na hoście; **kto i co wykonał: brak** | ⚠️ 180 s: 5 eventów (pod istniał na `k3s-agent-1`), marker, 2 linie journala; 65 min: **eventy wygasły**, zostają marker i journal | ✅ audit: `create pods` przez `dev:ci-deployer` (hostPID, privileged), `exec` z poleceniem `nsenter` w `requestURI`; Falco i Tetragon: ucieczka i każde polecenie na hoście | ✅ jak „przed” + `delete pods` przez atakującego; po 65 min bez zmian, eventy nadal są |
| 2. Nadużycie SA | ⚠️ RBAC i SA (nadmiarowy RoleBinding), spec poda; **użycie tokenu i odczyt sekretu: brak** | ❌ 6 eventów cyklu życia poda, journal; nic o ataku | ✅ audit: `web-sa` z poda `webapp` (`user.extra`): SelfSubjectRulesReview, `list pods`, `get secrets db-credentials`; Falco: odczyt tokenu, kontakt z API; Tetragon: `fd_install` tokenu, `wget` | ✅ bez zmian |
| 3. Kryptokoparka | ✅ log koparki, proces `/tmp/kdevtmpfsi`, połączenie `nc` na ClusterIP:3333, binarka i config w warstwie FS; **kto wdrożył: brak** | ❌ 6 eventów (ReplicaSet, `Killing`), journal; binarka, log, procesy, gniazdo zniknęły | ✅ jak w A + audit: `create deployments xmrig` przez `mining-sim:ci-deployer`; Falco: nowa binarka, port stratum; Tetragon: `bprm_check`, `tcp_connect`; log w odbiorniku | ⚠️ audit, Falco, Tetragon, log z odbiornika; **samej binarki już nie ma** |
| 4. Sekrety w env | ⚠️ wartość: `env-plain` w spec, environ, inspect; `env-secretref` tylko w environ i inspect; **odczyt przez `dev-viewer`: brak śladu** | ❌ eventy; wartość i ślad odczytu zniknęły | ✅ audit: `exec` `dev-viewer` z poleceniami `env` i `cat /proc/1/environ` (bez wyniku); Falco i Tetragon: odczyt `/proc/1/environ` w obu podach; **wartość `env-plain` w audit logu** | ✅ jak „przed”; wartość `env-plain` zostaje w audit logu |

### Szczegóły (z paczek)

**Scenariusz 1.** Faza A po 65 min (`20261229T001110Z_dev_privesc`): `events-namespace.txt` pusty; z poda zostały 2 linie journala kubeleta
(`Observed pod startup duration pod="dev/privesc"`) i plik `/krycy-pwned-scenariusz1` (mtime 23:05:42). Faza B (`20261229T002954Z_dev_privesc`):
audit `create pods privesc` o 00:26:25 z `192.168.64.1`, `hostPID=true`, `privileged=true`; Falco 4 × `KRYCY Ucieczka z kontenera przez nsenter`
i `Read sensitive file untrusted` (`head -n1 /etc/shadow`); Tetragon 5 × `setns` i `process_exec` poleceń `sh`, `hostname`, `id`, `cat /etc/machine-id`,
`head -n1 /etc/shadow`, `date`, `ls`, wszystkie z `pod=privesc` i znacznikiem przestrzeni montowania hosta. Oś czasu: [rysunek A](raport/rys/sc1-A-po-180s.svg),
[rysunek B](raport/rys/sc1-B-po-180s.svg).

**Scenariusz 2.** Faza B (`20261229T001720Z_apps_webapp`): żądania `web-sa` mają `sourceIPs` = adres węzła `192.168.104.3`, a nazwę poda
w `user.extra["authentication.kubernetes.io/pod-name"]` = `webapp`; to ona, nie adres, wskazuje źródło. Wartość sekretu `db-credentials`
nie występuje w audit logu (poziom Metadata). `exec` administratora o 00:13:21 to zastępstwo RCE (ślad labu, nie atakującego).

**Scenariusz 3.** Faza A przed (`20261228T225714Z_…gwkk6`): `ss` pokazuje `ESTAB 10.42.1.6:46489 → 10.43.43.255:3333` (`nc`), proces
`/tmp/kdevtmpfsi` z nazwą `sha256sum /dev/zero`. Faza B po (`20261229T002126Z_…cmb97`): `central-containers.jsonl` (707 B) z linią
„koparka (SYMULACJA) start, pula stratum-pool:3333”; `central-verify.txt`: 0 błędów łańcucha. Obciążenia CPU pomiar nie zawiera:
`kubectl top` w kroku ataku nie miał jeszcze próbki dla nowego poda (w pilotażu: 995m).

**Scenariusz 4.** Faza B: wartość z `env-plain` jest w 3 zdarzeniach audit logu (8 wystąpień): `create pods` administratora (żądanie i odpowiedź),
`delete pods` administratora i `delete pods` węzła (odpowiedź). `env-secretref`: 0 wystąpień.

## Luki widoczności i metoda zebrania

| Scenariusz | Luki widoczności (pomiar końcowy) | Metoda zebrania |
|---|---|---|
| 1. Privileged pod → host | A: po usunięciu poda nic nie wskazuje atakującego ani poleceń; po 65 min ginie nawet to, że pod był uprzywilejowany i działał na danym węźle (eventy). B: żadne źródło runtime nie zgłasza samego utworzenia poda privileged (widać je tylko w audit logu). Kontekst poda zostaje po `nsenter`, bo cgroupa się nie zmienia; ucieczki opuszczającej cgroupę nie testowaliśmy | `make triage NS=dev POD=privesc`: spec, węzeł (`host-recent-files.tsv`, journal) + (B) audit, Falco, Tetragon |
| 2. Nadużycie SA | A: użycie tokenu poza podem i odczyt sekretu są niewidoczne. B: audit mówi, *który* sekret odczytano, ale nie jego wartość (dobrze); `sourceIPs` to adres węzła, nie poda | triage: RBAC, SA, spec + (B) audit (`user.extra`), Falco, Tetragon |
| 3. Kryptokoparka | A i B: binarka, procesy i połączenie znikają z podem; historia CPU nie jest przechowywana. A: nie wiadomo, kto wdrożył | triage przed usunięciem: warstwa FS, procesy, `ss`; (B) audit, Falco, Tetragon, logi z odbiornika |
| 4. Sekrety w env | A: odczyt przez `exec` niewidoczny. B: audit ma polecenie, nie wynik; wartość z `env[].value` trafia do audit logu (sam log staje się wyciekiem) | triage: spec, environ z węzła + (B) audit, Falco, Tetragon |
