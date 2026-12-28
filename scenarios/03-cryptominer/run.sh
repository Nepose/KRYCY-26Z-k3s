#!/usr/bin/env bash
# Scenariusz 3: kryptokoparka (ATT&CK T1610 Deploy Container, T1496 Resource Hijacking).
# TYLKO SYMULACJA — bez prawdziwej puli wydobywczej. Uruchamiane na HOŚCIE (stacja analityka).
#
# Przebieg:
#   setup    — (admin) namespace $NS, fałszywa pula (stratum-pool) i konto atakującego
#   deploy   — (atakujący) Deployment koparki (xmrig)
#   observe  — pokazuje skutki: zużycie CPU (kubectl top), podrzuconą binarkę i config w podzie
#   delete   — (atakujący) usuwa Deployment koparki; potem drugi triage
#   clean    — usuwa namespace (UWAGA: przed usunięciem zrób triage!)
# Bez argumentu: setup + deploy + observe.
#
# Scenariusz uruchamiamy dwa razy: w fazie A (make phase-a) i w fazie B (make phase-b).
# Zebranie dowodów (zapisywalna warstwa FS = podrzucona binarka, gniazda): make triage.
# shellcheck source=scenarios/lib.sh
source "$(dirname "$0")/../lib.sh"

NS=${NS:-mining-sim}
DIR=$(cd "$(dirname "$0")" && pwd)

SA=ci-deployer

miner_pod() {
  kubectl get pod -n "$NS" -l app=xmrig -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true
}

setup() {
  log "scenariusz 3: (admin) namespace $NS, fałszywa pula i konto atakującego $SA (SYMULACJA)"
  kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -n "$NS" -f "$DIR/pool.yaml"
  kubectl apply -n "$NS" -f "$DIR/attacker.yaml"
  kubectl rollout status -n "$NS" deploy/stratum-pool --timeout=120s
}

deploy() {
  attacker_login "$NS" "$SA"
  log "scenariusz 3: (atakujący) tworzę Deployment koparki (SYMULACJA)"
  as_attacker apply -n "$NS" -f "$DIR/miner.yaml"
  as_attacker rollout status -n "$NS" deploy/xmrig --timeout=120s
  pod=$(miner_pod)
  node=$(kubectl get pod -n "$NS" "$pod" -o jsonpath='{.spec.nodeName}')
  log "koparka działa w podzie $pod na węźle: $node"
}

observe() {
  pod=$(miner_pod)
  [ -n "$pod" ] || die "pod koparki nie istnieje — najpierw deploy"
  log "scenariusz 3: skutki działania koparki (pod $pod)"
  echo "--- zużycie CPU (metrics-server; brak metryk = metryki się nie utrwalają) ---"
  kubectl top pod -n "$NS" 2>/dev/null || warn "kubectl top niedostępne (metryki i tak nie są dowodem — nie są przechowywane)"
  echo "--- podrzucona binarka i config koparki w kontenerze (dowód w zapisywalnej warstwie FS) ---"
  kubectl exec -n "$NS" "$pod" -- sh -c 'ls -l /tmp/kdevtmpfsi /tmp/.xmrig 2>/dev/null; echo; cat /tmp/.xmrig/config.json 2>/dev/null'
  log "gotowe. Teraz: make triage NS=$NS POD=$pod, potem $0 delete i drugi triage"
}

delete_miner() {
  pod=$(miner_pod)
  [ -n "$pod" ] || die "pod koparki nie istnieje — nie ma czego usuwać"
  attacker_login "$NS" "$SA"
  log "scenariusz 3: (atakujący) usuwam Deployment koparki"
  as_attacker delete deployment -n "$NS" xmrig --timeout=120s
  kubectl wait -n "$NS" --for=delete "pod/$pod" --timeout=120s   # pod znika później niż Deployment
  after_delete "$NS" "$pod"
}

clean() {
  warn "usuwam namespace $NS (koparka + fałszywa pula) — rób to DOPIERO po triage"
  kubectl delete namespace "$NS" --ignore-not-found --wait=false
}

case ${1:-all} in
  setup)   setup ;;
  deploy)  deploy ;;
  observe) observe ;;
  delete)  delete_miner ;;
  clean)   clean ;;
  all)     setup; deploy; observe ;;
  *) echo "Użycie: $0 [setup|deploy|observe|delete|clean]" >&2; exit 2 ;;
esac
