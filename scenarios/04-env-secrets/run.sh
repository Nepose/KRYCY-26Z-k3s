#!/usr/bin/env bash
# Scenariusz 4: sekrety w zmiennych środowiskowych (ATT&CK T1552 Unsecured Credentials:
# T1552.007 Container API, T1552.001 Credentials In Files). Uruchamiane na HOŚCIE (stacja analityka).
#
# Przebieg:
#   deploy  — (admin) namespace, konto atakującego, Secret (dla wariantu 2) i dwa pody:
#             env-plain (sekret wprost w env), env-secretref (sekret przez secretKeyRef)
#   read    — (atakujący, bez prawa do Secretów) cztery drogi odczytu sekretu z env dla obu wariantów
#             (spec poda, exec, /proc/1/environ z wnętrza kontenera, /proc z węzła)
#   delete  — usuwa oba pody; potem drugi triage
#   clean   — usuwa namespace (UWAGA: przed usunięciem zrób triage!)
# Bez argumentu: deploy + read.
#
# Scenariusz uruchamiamy dwa razy: w fazie A (make phase-a) i w fazie B (make phase-b).
# shellcheck source=scenarios/lib.sh
source "$(dirname "$0")/../lib.sh"

NS=${NS:-secrets-demo}
DIR=$(cd "$(dirname "$0")" && pwd)
SA=dev-viewer

deploy() {
  log "scenariusz 4: tworzę namespace $NS, Secret i dwa pody (env-plain, env-secretref)"
  kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -n "$NS" -f "$DIR/attacker.yaml"
  kubectl apply -n "$NS" -f "$DIR/secret.yaml"
  kubectl apply -n "$NS" -f "$DIR/pods.yaml"
  kubectl wait -n "$NS" --for=condition=Ready pod/env-plain pod/env-secretref --timeout=120s
  node=$(kubectl get pod -n "$NS" env-plain -o jsonpath='{.spec.nodeName}')
  log "pody działają na węźle: $node"
}

read_secrets() {
  attacker_login "$NS" "$SA"
  log "scenariusz 4: drogi odczytu sekretu z env (porównanie wariantów)"
  echo
  echo "=== DROGA 1: spec poda (kubectl get pod -o yaml) — kto ma 'get pods' (T1552.007) ==="
  echo "--- env-plain: wartość sekretu JEST w specyfikacji (antywzorzec) ---"
  as_attacker get pod -n "$NS" env-plain -o jsonpath='{range .spec.containers[0].env[*]}{.name}{"="}{.value}{"\n"}{end}'
  echo "--- env-secretref: w specyfikacji tylko ODNIESIENIE, nie wartość ---"
  as_attacker get pod -n "$NS" env-secretref -o jsonpath='{range .spec.containers[0].env[*]}{.name}{" -> secretKeyRef "}{.valueFrom.secretKeyRef.name}{"/"}{.valueFrom.secretKeyRef.key}{"\n"}{end}'
  echo
  echo "=== DROGA 2: kubectl exec ... env — oba warianty ujawniają WARTOŚĆ w czasie działania ==="
  for p in env-plain env-secretref; do
    printf '%s: ' "$p"; as_attacker exec -n "$NS" "$p" -- env | grep '^API_TOKEN='
  done
  echo
  echo "=== DROGA 3: /proc/1/environ z WNĘTRZA kontenera (T1552.001) — reguła Falco 'KRYCY Odczyt zmiennych…' ==="
  for p in env-plain env-secretref; do
    # potok działa w kontenerze: to cat (proces z listy w regule) otwiera /proc/1/environ
    printf '%s: ' "$p"
    as_attacker exec -n "$NS" "$p" -- sh -c "cat /proc/1/environ | tr '\\0' '\\n' | grep '^API_TOKEN='"
  done
  echo
  echo "=== DROGA 4: /proc/<pid>/environ z węzła — zdejmuje triage (container-*-environ.txt) ==="
  echo "  make triage NS=$NS POD=env-plain   # oraz POD=env-secretref"
  log "gotowe. Teraz triage obu podów, potem $0 delete i drugi triage; w fazie B sprawdź też audit log"
}

delete_pods() {
  log "scenariusz 4: usuwam oba pody (rutynowe działanie zespołu, bez wiedzy o incydencie)"
  kubectl delete pod -n "$NS" env-plain env-secretref --timeout=120s
  after_delete "$NS" env-plain
  after_delete "$NS" env-secretref
}

clean() {
  warn "usuwam namespace $NS (Secret + oba pody) — rób to DOPIERO po triage"
  kubectl delete namespace "$NS" --ignore-not-found --wait=false
}

case ${1:-all} in
  deploy) deploy ;;
  read)   read_secrets ;;
  delete) delete_pods ;;
  clean)  clean ;;
  all)    deploy; read_secrets ;;
  *) echo "Użycie: $0 [deploy|read|delete|clean]" >&2; exit 2 ;;
esac
