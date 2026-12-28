#!/usr/bin/env bash
# K.8: instaluje albo aktualizuje Tetragona obok Falco i nakłada polityki obserwacyjne projektu.
# Użycie: detection/tetragon/install.sh [--uninstall]
# Przykładu blokowania (enforcement-example/) ten skrypt celowo nie nakłada.
# shellcheck source=infra/lib.sh
source "$(dirname "$0")/../../infra/lib.sh"
need kubectl
need helm
export KUBECONFIG=$KUBECONFIG_PATH
D="$REPO_ROOT/detection/tetragon"

if [ "${1:-}" = "--uninstall" ]; then
  # Razem z chartem znikają CRD (crds.installMethod=helm), a z nimi wszystkie polityki.
  # Log /var/log/tetragon na węzłach zostaje.
  helm uninstall tetragon --namespace tetragon --wait
  exit 0
fi

log "Tetragon: chart $TETRAGON_CHART_VERSION"
helm upgrade --install tetragon tetragon \
  --repo https://helm.cilium.io \
  --version "$TETRAGON_CHART_VERSION" \
  --namespace tetragon --create-namespace \
  --values "$D/values.yaml" \
  --wait --timeout 10m
kubectl -n tetragon rollout status daemonset/tetragon --timeout=5m
kubectl wait --for=condition=Established --timeout=60s crd/tracingpolicies.cilium.io

log "Polityki obserwacyjne (policies/)"
kubectl apply -f "$D/policies/"

# `kubectl apply` udaje się także wtedy, gdy jądro odrzuci politykę, więc pytamy każdego agenta.
# loaded POD POLITYKA — czy agent ma politykę w stanie "enabled" (nie: error, partially_enabled…)
loaded() {
  local list
  list=$(kubectl -n tetragon exec "$1" -c tetragon -- tetra tracingpolicy list 2>/dev/null) || return 1
  grep -Eq "[[:space:]]$2[[:space:]].*[[:space:]]enabled[[:space:]]" <<< "$list"
}
policies=$(kubectl get -f "$D/policies/" -o jsonpath='{.items[*].metadata.name}')
pods=$(kubectl -n tetragon get pods -l app.kubernetes.io/name=tetragon -o name)
failed=0
for pod in $pods; do
  for policy in $policies; do
    for i in $(seq 1 15); do
      loaded "$pod" "$policy" && break
      [ "$i" -lt 15 ] || { warn "$pod: polityka $policy nie jest aktywna"; failed=1; }
      sleep 2
    done
  done
  kubectl -n tetragon exec "$pod" -c tetragon -- tetra tracingpolicy list
done
kubectl -n tetragon get pods -o wide
[ "$failed" -eq 0 ] || die "nie wszystkie polityki działają (kubectl -n tetragon logs ds/tetragon -c tetragon)"
log "Zdarzenia:  kubectl -n tetragon logs -l app.kubernetes.io/name=tetragon -c export-stdout -f"
