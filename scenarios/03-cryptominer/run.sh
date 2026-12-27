#!/usr/bin/env bash
# Scenariusz 3: kryptokoparka (ATT&CK T1610 Deploy Container, T1496 Resource Hijacking).
# TYLKO SYMULACJA — bez prawdziwej puli wydobywczej. Uruchamiane na HOŚCIE (stacja analityka).
#
# Przebieg:
#   deploy   — fałszywa pula (stratum-pool) + Deployment koparki (xmrig) w namespace $NS
#   observe  — pokazuje skutki: zużycie CPU (kubectl top), podrzuconą binarkę i config w podzie
#   clean    — usuwa namespace (UWAGA: przed usunięciem zrób triage!)
# Bez argumentu: deploy + observe.
#
# Scenariusz uruchamiamy dwa razy: w fazie A (make phase-a) i w fazie B (make phase-b).
# Zebranie dowodów (zapisywalna warstwa FS = podrzucona binarka, gniazda): make triage.
# shellcheck source=infra/lib.sh
source "$(dirname "$0")/../../infra/lib.sh"
need kubectl
export KUBECONFIG=${KUBECONFIG:-$KUBECONFIG_PATH}

NS=${NS:-mining-sim}
DIR=$(cd "$(dirname "$0")" && pwd)

deploy() {
  log "scenariusz 3: tworzę namespace $NS, fałszywą pulę i Deployment koparki (SYMULACJA)"
  kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -n "$NS" -f "$DIR/pool.yaml"
  kubectl apply -n "$NS" -f "$DIR/miner.yaml"
  kubectl rollout status -n "$NS" deploy/stratum-pool --timeout=120s
  kubectl rollout status -n "$NS" deploy/xmrig --timeout=120s
  pod=$(kubectl get pod -n "$NS" -l app=xmrig -o jsonpath='{.items[0].metadata.name}')
  node=$(kubectl get pod -n "$NS" "$pod" -o jsonpath='{.spec.nodeName}')
  log "koparka działa w podzie $pod na węźle: $node"
}

observe() {
  pod=$(kubectl get pod -n "$NS" -l app=xmrig -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
  [ -n "$pod" ] || die "pod koparki nie istnieje — najpierw deploy"
  log "scenariusz 3: skutki działania koparki (pod $pod)"
  echo "--- zużycie CPU (metrics-server; brak metryk = metryki się nie utrwalają) ---"
  kubectl top pod -n "$NS" 2>/dev/null || warn "kubectl top niedostępne (metryki i tak nie są dowodem — nie są przechowywane)"
  echo "--- podrzucona binarka i config koparki w kontenerze (dowód w zapisywalnej warstwie FS) ---"
  kubectl exec -n "$NS" "$pod" -- sh -c 'ls -l /tmp/kdevtmpfsi /tmp/.xmrig 2>/dev/null; echo; cat /tmp/.xmrig/config.json 2>/dev/null'
  log "gotowe. Teraz: make triage NS=$NS POD=$pod (zbierze m.in. upperdir = podrzucone pliki)"
}

clean() {
  warn "usuwam namespace $NS (koparka + fałszywa pula) — rób to DOPIERO po triage"
  kubectl delete namespace "$NS" --ignore-not-found --wait=false
}

case ${1:-all} in
  deploy)  deploy ;;
  observe) observe ;;
  clean)   clean ;;
  all)     deploy; observe ;;
  *) echo "Użycie: $0 [deploy|observe|clean]" >&2; exit 2 ;;
esac
