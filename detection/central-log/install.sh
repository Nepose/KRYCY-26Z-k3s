#!/usr/bin/env bash
# K.4/K.5: wysyłka logów poza węzły. Uruchamia odbiornik na stacji analityka i Fluent Bit w klastrze.
# Użycie: detection/central-log/install.sh [--uninstall | --stop | --status]
#   bez argumentu  odbiornik (w tle) + Fluent Bit na każdym węźle
#   --uninstall    usuwa Fluent Bit i zatrzymuje odbiornik; zebrane logi zostają w evidence/central
#   --stop         zatrzymuje tylko odbiornik (Fluent Bit buforuje wtedy na dysku węzła)
#   --status       kod 0, gdy odbiornik odpowiada i Fluent Bit działa
# Adres odbiornika widziany z węzłów można nadpisać zmienną COLLECTOR_HOST.
# shellcheck source=infra/lib.sh
source "$(dirname "$0")/../../infra/lib.sh"
need kubectl
need helm
need python3
export KUBECONFIG=$KUBECONFIG_PATH
D="$REPO_ROOT/detection/central-log"
CENTRAL_DIR=${CENTRAL_DIR:-$REPO_ROOT/evidence/central}
COLLECTOR_PORT=${COLLECTOR_PORT:-18080}
TOKEN_FILE="$REPO_ROOT/.kube/collector-token"   # .kube/ jest poza gitem
PID_FILE="$REPO_ROOT/.kube/collector.pid"
LOG_FILE="$REPO_ROOT/.kube/collector.log"

# Adres stacji analityka w sieci, w której widzą ją węzły
collector_host() {
  local ip
  if [ -n "${COLLECTOR_HOST:-}" ]; then echo "$COLLECTOR_HOST"; return; fi
  if [ "$TRANSPORT" = lima ]; then      # vzNAT: host ma adres .1
    ip=$(node_out "$SERVER" "$REMOTE_DIR/node/node-ip.sh" "$API_IFACE")
    echo "${ip%.*}.1"
  else                                  # libvirt: host jest bramą sieci NAT
    node_out "$SERVER" sh -c "ip -4 route show default | awk '{print \$3; exit}'"
  fi
}
collector_running() { [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; }

stop_collector() {
  if collector_running; then kill "$(cat "$PID_FILE")"; log "odbiornik zatrzymany"; fi
  rm -f "$PID_FILE"
}

start_collector() {
  local host=$1 i
  if collector_running; then log "odbiornik już działa (PID $(cat "$PID_FILE"))"; return; fi
  if [ ! -s "$TOKEN_FILE" ]; then
    mkdir -p "$(dirname "$TOKEN_FILE")"
    (umask 077; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$TOKEN_FILE")
  fi
  nohup python3 "$D/collector.py" serve --host "$host" --port "$COLLECTOR_PORT" \
    --token-file "$TOKEN_FILE" --dir "$CENTRAL_DIR" >> "$LOG_FILE" 2>&1 </dev/null &
  echo $! > "$PID_FILE"
  for i in 1 2 3 4 5 6 7 8 9 10; do
    curl -fsS -m 2 "http://$host:$COLLECTOR_PORT/" >/dev/null 2>&1 && { log "odbiornik działa na $host:$COLLECTOR_PORT"; return; }
    sleep "$((i > 3 ? 2 : 1))"
  done
  die "odbiornik nie wystartował, szczegóły: $LOG_FILE"
}

case ${1:-} in
  --uninstall)
    helm uninstall fluent-bit --namespace logging || true
    stop_collector; exit 0 ;;
  --stop) stop_collector; exit 0 ;;
  --status)
    collector_running || die "odbiornik nie działa (make central-log)"
    kubectl -n logging rollout status daemonset/fluent-bit --timeout=10s; exit 0 ;;
  "") ;;
  *) echo "Użycie: $0 [--uninstall|--stop|--status]" >&2; exit 2 ;;
esac

HOST=$(collector_host)
start_collector "$HOST"
for n in $(all_nodes); do
  node_out "$n" curl -fsS -m 5 "http://$HOST:$COLLECTOR_PORT/" >/dev/null \
    || die "węzeł $n nie widzi odbiornika $HOST:$COLLECTOR_PORT (firewall na stacji analityka? COLLECTOR_HOST?)"
done

kubectl create namespace logging --dry-run=client -o yaml | kubectl apply -f - >/dev/null
# Token idzie z pliku, a nie w argumencie, żeby nie było go widać na liście procesów
kubectl create secret generic krycy-collector -n logging --dry-run=client -o yaml \
  --from-literal=COLLECTOR_HOST="$HOST" --from-literal=COLLECTOR_PORT="$COLLECTOR_PORT" \
  --from-file=COLLECTOR_TOKEN=<(tr -d '\n' < "$TOKEN_FILE") | kubectl apply -f - >/dev/null

log "Fluent Bit: chart $FLUENT_BIT_CHART_VERSION"
helm upgrade --install fluent-bit fluent-bit \
  --repo https://fluent.github.io/helm-charts \
  --version "$FLUENT_BIT_CHART_VERSION" \
  --namespace logging \
  --values "$D/values.yaml" \
  --wait --timeout 10m >/dev/null
kubectl -n logging rollout status daemonset/fluent-bit --timeout=5m
kubectl -n logging get pods -o wide
log "Logi: ${CENTRAL_DIR#"$REPO_ROOT"/}/<węzeł>/{containers,audit,journal}.jsonl"
