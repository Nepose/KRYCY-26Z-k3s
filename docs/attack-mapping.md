# Reguły detekcji i mapowanie na ATT&CK for Containers (K.7, nice-to-have)

| Reguła (Falco) | Technika ATT&CK | Scenariusz | Przetestowana |
|---|---|---|---|
| `KRYCY Odczyt tokenu ServiceAccount przez narzędzie powłoki` | T1528 Steal Application Access Token | 2 | ✅ `tests/smoke.sh`, [przykładowe zdarzenie](logs/sample-falco-sa-token-read.json) |
| `KRYCY Ucieczka z kontenera przez nsenter` | T1611 Escape to Host | 1 | ✅ scenariusz 1, faza B: pilotaż 2026-12-28 i pomiar końcowy 2026-12-29 |
| `KRYCY Połączenie na port stratum (kryptokoparka)` | T1496 Resource Hijacking | 3 | ✅ scenariusz 3, faza B: pilotaż 2026-12-28 i pomiar końcowy 2026-12-29 (po poprawce, patrz niżej) |
| `KRYCY Odczyt zmiennych środowiskowych procesu` | T1552.007 Unsecured Credentials: Container API | 4 | ✅ scenariusz 4, faza B: pilotaż 2026-12-28 i pomiar końcowy 2026-12-29 |

Reguły: [detection/falco/rules/krycy-rules.yaml](../detection/falco/rules/krycy-rules.yaml).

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
