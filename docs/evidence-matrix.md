# Macierz dowodów (K.3)

Główny wynik badania: dla każdego scenariusza, jakie dowody są dostępne w fazie A (domyślny k3s)
i w fazie B (forensic readiness), czego nie widać i jak to zebrać.

Legenda: ✅ dostępne · ⚠️ częściowo / tylko gdy pod jeszcze istnieje · ❌ brak

## Źródła dowodów

| Źródło | Faza A | Faza B | Ginie, gdy… |
|---|---|---|---|
| Audit log API servera | ❌ wyłączony | ✅ | rotacja (30 dni / 10 × 100 MB), utrata węzła serwera |
| Eventy Kubernetesa | ⚠️ 1 h | ⚠️ 24 h | minie TTL |
| Logi kontenerów (`/var/log/pods`) | ⚠️ | ⚠️ większa retencja | usunięcie poda |
| Zapisywalna warstwa FS kontenera | ⚠️ | ⚠️ | usunięcie kontenera |
| Procesy, syscalle, połączenia | ❌ | ✅ Falco | (w fazie B zapisane w logu Falco) |
| Journal k3s na węźle | ✅ | ✅ | utrata węzła, rotacja journald |
| Pamięć procesu | ❌ | ❌ (X.1: checkpoint CRIU) | restart lub usunięcie kontenera |

TODO: zweryfikować każdy wiersz eksperymentalnie, z dowodem (zrzut lub wycinek z `evidence/`).

## Wyniki pomiarów

Procedura: [scenarios/README.md](../scenarios/README.md). „Przed” i „po” odnoszą się do usunięcia poda.
Wpisujemy tylko obserwacje z przebiegów, z nazwą paczki z `evidence/` albo logu z `docs/logs/`.

| Scenariusz | Faza A, przed | Faza A, po | Faza B, przed | Faza B, po |
|---|---|---|---|---|
| 1. Privileged pod → host | TODO | TODO | TODO | TODO |
| 2. Nadużycie SA | TODO | TODO | TODO | TODO |
| 3. Kryptokoparka | TODO | TODO | TODO | TODO |
| 4. Sekrety w env | TODO | TODO | TODO | TODO |

## Scenariusze

Kolumny „faza A/B” to **oczekiwane** dowody (hipotezy ze scenariuszy); zweryfikować przebiegiem
na klastrze i podmienić na obserwacje z `evidence/`.

| Scenariusz | Dowody: faza A | Dowody: faza B | Luki widoczności | Metoda zebrania |
|---|---|---|---|---|
| 1. Privileged pod → host | marker persystencji na węźle, journal k3s/kubelet; logi/FS poda do czasu `delete` | + audit: `create` poda privileged+hostPID; Falco: nsenter (T1611), Launch Privileged Container, Read sensitive file | działania po ucieczce to procesy hosta (bez kontekstu poda); pamięć procesu nieutrwalona | `make triage NS=dev POD=privesc`: spec/logi poda, crictl, FS, zmienione pliki hosta (marker), journal, RBAC + (B) audit, Falco |
| 2. Nadużycie SA | niemal nic: bez audit logu użycie tokenu i kradzież sekretu niewidoczne | + audit: żądania `system:serviceaccount:apps:web-sa` (selfsubjectrulesreviews, get/list pods, get secrets — Metadata); Falco: odczyt tokenu (T1528) | wartość sekretu nie trafia do logu (dobre), ale analityk nie wie *co* wyciekło; token ważny ~1 h z dowolnego miejsca | triage: kontekst RBAC (SA, RoleBindings), spec/logi poda + (B) audit, Falco |
| 3. Kryptokoparka | po `delete` prawie nic: metryki CPU nieprzechowywane, logi giną z podem; (żywy pod) binarka w upperdir, proces `kdevtmpfsi`, gniazdo :3333 | + audit: `create deployments.apps` (kto postawił koparkę); Falco: połączenie na port stratum (T1496) | metryki to tylko bieżąca próbka — brak historii obciążenia; połączenie widać tylko gdy trwa | triage: upperdir (`kdevtmpfsi`, `config.json`), procesy, gniazda (`ss`) + (B) audit, Falco |
| 4. Sekrety w env | sekret widoczny przez `get pods` (wariant 1) lub exec; odczyt specyfikacji bez śladu | wariant 1: wartość sekretu **w audit logu** (create pods = RequestResponse); wariant 2: czysto (tylko secretKeyRef); Falco: odczyt `/proc/*/environ` (T1552) | `get pods` w logu nie mówi, że chodziło o sekret; `exec env`: w audit logu widać polecenie (`requestURI`), ale nie jego wynik; w interaktywnej powłoce tylko `command=sh` | triage: spec poda (wariant 1 z wartością), `container-*-environ.txt` + (B) audit |
