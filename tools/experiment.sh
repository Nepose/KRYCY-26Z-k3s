#!/usr/bin/env bash
# Przebieg pomiarowy (K.2, K.3): scenariusze jeden po drugim, w bieżącej fazie klastra.
# Dla każdego: atak -> triage -> usunięcie poda -> triage po każdym z opóźnień -> sprzątanie.
# Następny scenariusz rusza dopiero po sprzątnięciu poprzedniego, więc ślady się nie mieszają.
#
# Użycie: tools/experiment.sh                          (albo: make experiment)
#   SC="1 3"            które scenariusze (domyślnie "1 2 3 4")
#   DELAYS="180 3900"   po ilu sekundach od usunięcia poda mierzyć (domyślnie "180")
#   SETTLE=25           ile sekund czekać po ataku na pierwszy pomiar
#
# Wynik: evidence/przebiegi-<czas UTC>-faza-<A|B>/ (poza gitem: logi mogą zawierać tokeny),
# w tym summary.tsv z kodem wyjścia każdego kroku i nazwą powstałej paczki dowodów.
# Skrypt nie przełącza faz i nie usuwa VM-ek; kolejność faz: scenarios/README.md.
# shellcheck source=infra/lib.sh
source "$(dirname "$0")/../infra/lib.sh"
need kubectl
export KUBECONFIG=${KUBECONFIG:-$KUBECONFIG_PATH}
SC=${SC:-1 2 3 4}
DELAYS=${DELAYS:-180}
SETTLE=${SETTLE:-25}

# Domyślne nazwy scenariuszy; nadpisanie NS/POD przez środowisko rozjechałoby atak i triage
unset NS POD SA

scenario_dir() {
  case $1 in
    1) echo 01-privileged-escape ;;
    2) echo 02-sa-abuse ;;
    3) echo 03-cryptominer ;;
    4) echo 04-env-secrets ;;
    *) die "nieznany scenariusz '$1' (dozwolone: 1 2 3 4)" ;;
  esac
}
scenario_ns() {
  case $1 in 1) echo dev ;; 2) echo apps ;; 3) echo mining-sim ;; 4) echo secrets-demo ;; esac
}
# Pody do triage; nazwę poda koparki nadaje Deployment, więc trzeba o nią zapytać po ataku
scenario_pods() {
  case $1 in
    1) echo privesc ;;
    2) echo webapp ;;
    3) kubectl get pod -n mining-sim -l app=xmrig -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' ;;
    4) echo env-plain env-secretref ;;
  esac
}

# step NAZWA POLECENIE... — pełne wyjście do pliku, wynik do summary.tsv; zwraca kod polecenia
step() {
  local name=$1 rc=0 package; shift
  "$@" > "$RUN/$name.log" 2>&1 || rc=$?
  package=$(grep -oE 'evidence/[^ ]+\.tar\.gz$' "$RUN/$name.log" | tail -1 || true)
  printf '%s\t%s\trc=%s\t%s\n' "$(date -u +%FT%TZ)" "$name" "$rc" "${package:--}" >> "$RUN/summary.tsv"
  log "$name: rc=$rc ${package:-}"
  return "$rc"
}
must() { step "$@" || die "krok '$1' nie powiódł się, szczegóły: ${RUN#"$REPO_ROOT"/}/$1.log"; }

# --- Warunki wstępne: bez nich faza A zebrałaby dowody z fazy B albo faza B nie miałaby telemetrii ---
PHASE=$(node_out "$SERVER" "$REMOTE_DIR/node/set-phase.sh" status)
FALCO=0; kubectl get daemonset -n falco falco >/dev/null 2>&1 && FALCO=1
case $PHASE in
  A) [ "$FALCO" -eq 0 ] || die "faza A, a Falco działa (make falco-remove)"
     old=$(node_out "$SERVER" sh -c 'ls /var/lib/rancher/k3s/server/logs/audit*.log 2>/dev/null || true')
     [ -z "$old" ] || die "faza A, a na serwerze jest stary audit log; potrzebny świeży klaster (make down && make up)" ;;
  B) [ "$FALCO" -eq 1 ] || die "faza B bez Falco (make falco)" ;;
  *) die "nieznana faza '$PHASE'" ;;
esac
for s in $SC; do
  scenario_dir "$s" >/dev/null
  ! kubectl get namespace "$(scenario_ns "$s")" >/dev/null 2>&1 \
    || die "namespace $(scenario_ns "$s") już istnieje; najpierw: scenarios/$(scenario_dir "$s")/run.sh clean"
done

RUN="$REPO_ROOT/evidence/przebiegi-$(date -u +%Y%m%dT%H%M%SZ)-faza-$PHASE"
mkdir -p "$RUN"
{
  echo "faza:        $PHASE"
  echo "scenariusze: $SC"
  echo "opóźnienia:  $DELAYS s po usunięciu poda; $SETTLE s po ataku"
  echo "commit:      $(git -C "$REPO_ROOT" rev-parse --short HEAD) $(git -C "$REPO_ROOT" status --porcelain | wc -l | tr -d ' ') niezacommitowanych plików"
} > "$RUN/00-parametry.txt"

for s in $SC; do
  dir=$(scenario_dir "$s"); ns=$(scenario_ns "$s"); run="$REPO_ROOT/scenarios/$dir/run.sh"
  log "=== scenariusz $s ($dir), faza $PHASE ==="
  must "$s-1-atak" "$run"
  pods=$(scenario_pods "$s")
  [ -n "$pods" ] || die "scenariusz $s: brak podów do triage (czy atak utworzył pody? zob. ${RUN#"$REPO_ROOT"/}/$s-1-atak.log)"
  sleep "$SETTLE"
  for p in $pods; do must "$s-2-triage-przed-$p" "$REPO_ROOT/triage/triage.sh" -n "$ns" -p "$p"; done
  must "$s-3-usuniecie" "$run" delete
  deleted=$(date +%s)
  for d in $DELAYS; do
    left=$(( deleted + d - $(date +%s) ))
    [ "$left" -le 0 ] || { log "czekam $left s na pomiar po $d s"; sleep "$left"; }
    for p in $pods; do must "$s-4-triage-po-${d}s-$p" "$REPO_ROOT/triage/triage.sh" -n "$ns" -p "$p"; done
  done
  must "$s-5-sprzatanie" "$run" clean
  kubectl wait --for=delete "namespace/$ns" --timeout=180s >/dev/null 2>&1 \
    || ! kubectl get namespace "$ns" >/dev/null 2>&1 || die "namespace $ns nie zniknął w 3 minuty"
done
log "Gotowe: ${RUN#"$REPO_ROOT"/}/summary.tsv"
column -t -s "$(printf '\t')" "$RUN/summary.tsv"
