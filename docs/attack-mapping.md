# Reguły detekcji i mapowanie na ATT&CK for Containers (K.7, nice-to-have)

| Reguła (Falco) | Technika ATT&CK | Scenariusz | Przetestowana |
|---|---|---|---|
| `KRYCY Odczyt tokenu ServiceAccount przez narzędzie powłoki` | T1528 Steal Application Access Token | 2 | ✅ `tests/smoke.sh`, [przykładowe zdarzenie](logs/sample-falco-sa-token-read.json) |
| `KRYCY Ucieczka z kontenera przez nsenter` | T1611 Escape to Host | 1 | ✅ scenariusz 1, faza B: pilotaż 2026-12-28 i pomiar końcowy 2026-12-29 |
| `KRYCY Połączenie na port stratum (kryptokoparka)` | T1496 Resource Hijacking | 3 | ✅ scenariusz 3, faza B: pilotaż 2026-12-28 i pomiar końcowy 2026-12-29 (po poprawce, patrz niżej) |
| `KRYCY Odczyt zmiennych środowiskowych procesu` | T1552.001 Unsecured Credentials: Credentials In Files | 4 | ✅ scenariusz 4, faza B: pilotaż 2026-12-28 i pomiar końcowy 2026-12-29 |

Reguły: [detection/falco/rules/krycy-rules.yaml](../detection/falco/rules/krycy-rules.yaml).

**Dlaczego T1552.001, a nie T1552.007** (sprawdzone w ATT&CK v20.2, 2026-12-29). T1552.007 *Container API* to zdobycie
poświadczeń **przez API** Dockera albo Kubernetesa (przykłady: odczyt obiektów Secret z API servera). Reguła wykrywa co innego:
proces w kontenerze otwiera plik `/proc/<pid>/environ`. To T1552.001 *Credentials In Files*, które macierz Containers
obejmuje; wśród przykładów tej techniki jest odczyt poświadczeń z `/proc/self/environ`. T1552.007 pasuje do innej drogi
ze scenariusza 4: odczytu wartości z `env[].value` w specyfikacji poda (`kubectl get pod -o yaml`). Tę drogę widać tylko
w audit logu (`get pods` konta `dev-viewer`); reguły Falco na nią nie ma, bo lab nie używa wtyczki `k8saudit`.
Pierwsza wersja mapowania podawała T1552.007, a sama reguła miała tag T1552.

Reguła stratum w pierwszej wersji nie zadziałała: używała domyślnego makra Falco `outbound`, które pomija adresy
prywatne (RFC 1918), a pula labu ma ClusterIP. Teraz obejmuje też połączenia do sieci wewnętrznej.

Reguły **domyślne** Falco, które zadziałały w tym samym przebiegu:

| Scenariusz | Reguła domyślna |
|---|---|
| 1 | `Read sensitive file untrusted` (`/etc/shadow`) |
| 2 | `Contact K8S API Server From Container` |
| 3 | `Drop and execute new binary in container` |
| 4 | żadna |

Samego utworzenia uprzywilejowanego poda (scenariusz 1) nie zgłosiła żadna reguła; widać je w audit logu.
