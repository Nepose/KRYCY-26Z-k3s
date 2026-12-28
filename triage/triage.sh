#!/usr/bin/env bash
# X.3: triage IR dla poda. Zabezpiecza dowody w kolejności ulotności, liczy SHA-256 i pakuje.
# Użycie: triage/triage.sh -n NAMESPACE -p POD [-o KATALOG] [--no-node]
#
# Kolejność (od najbardziej ulotnych):
#   10 logi kontenerów (znikają razem z podem)
#   20 specyfikacja i stan poda
#   30 węzeł: crictl inspect, procesy i połączenia kontenera, zapisywalna warstwa FS, logi z dysku, journal k3s,
#      ostatnio zmienione pliki hosta (skutki ucieczki z kontenera)
#   40 kontekst klastra: eventy (TTL!), service account, RBAC, NetworkPolicy
#   50 telemetria: audit log API servera, zdarzenia Falco i Tetragona z węzła poda, logi centralne poda
# Gdy poda już nie ma albo nie ma on węzła (Pending), nie wiadomo, gdzie działał: kroki 30 i 50 obejmują
# wtedy wszystkie węzły (katalogi 30-node-<węzeł>/).
# Kod kroku węzła w collection.log jest różny od 0 także wtedy, gdy węzeł zwrócił uszkodzone archiwum;
# surowe archiwum zostaje wtedy w paczce jako 30-node*.tar.
# Skrypt tylko czyta (żadnych exec do kontenera); każdy krok jest logowany w collection.log.
# shellcheck source=infra/lib.sh
source "$(dirname "$0")/../infra/lib.sh"
need kubectl
export KUBECONFIG=${KUBECONFIG:-$KUBECONFIG_PATH}

NS=""; POD=""; OUT=""; NODE_LEVEL=1
while [ $# -gt 0 ]; do
  case $1 in
    -n) NS=$2; shift 2 ;;
    -p) POD=$2; shift 2 ;;
    -o) OUT=$2; shift 2 ;;
    --no-node) NODE_LEVEL=0; shift ;;
    *) echo "Użycie: $0 -n NAMESPACE -p POD [-o KATALOG] [--no-node]" >&2; exit 2 ;;
  esac
done
if [ -z "$NS" ] || [ -z "$POD" ]; then
  echo "Użycie: $0 -n NAMESPACE -p POD [-o KATALOG] [--no-node]" >&2; exit 2
fi

# Paczka dowodów zawiera tokeny i environ z sekretami — tylko dla właściciela (0700/0600).
umask 077
TS=$(date -u +%Y%m%dT%H%M%SZ)
OUT=${OUT:-$REPO_ROOT/evidence/${TS}_${NS}_${POD}}
mkdir -p "$OUT"
LOG="$OUT/collection.log"

# collect PLIK POLECENIE... — stdout do pliku; stderr, czas i kod wyjścia do collection.log.
# Błąd pojedynczego kroku nie przerywa zbierania (brak dowodu to też wynik).
collect() {
  local file=$1 rc=0; shift
  mkdir -p "$(dirname "$OUT/$file")"
  "$@" > "$OUT/$file" 2>> "$LOG.stderr" || rc=$?
  printf '%s\trc=%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$rc" "$file" "$*" >> "$LOG"
  [ "$rc" -eq 0 ] || warn "krok '$file' zakończony kodem $rc"
  return 0
}
jp() { kubectl get pod -n "$NS" "$POD" -o "jsonpath=$1" 2>/dev/null || true; }

log "Triage $NS/$POD -> ${OUT#"$REPO_ROOT"/}"
{
  echo "analityk:      $(whoami)@$(hostname)"
  echo "start (UTC):   $TS"
  echo "kontekst:      $(kubectl config current-context 2>/dev/null)"
  echo "cel:           pod $NS/$POD"
  echo "faza labu:     $(node_out "$SERVER" "$REMOTE_DIR/node/set-phase.sh" status 2>/dev/null || echo '?')"
  echo "narzędzie:     triage.sh @ $(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo '?')"
} > "$OUT/00-metadata.txt"
collect 00-cluster-version.txt kubectl version

POD_EXISTS=1
kubectl get pod -n "$NS" "$POD" >/dev/null 2>&1 || POD_EXISTS=0
if [ "$POD_EXISTS" -eq 0 ]; then
  warn "Pod $NS/$POD nie istnieje. Logi, stan i FS kontenera są już utracone; zbieram to, co zostało na węzłach i w klastrze."
  echo "POD NIE ISTNIAŁ W CHWILI TRIAGE" >> "$OUT/00-metadata.txt"
fi

NODE=$(jp '{.spec.nodeName}')
# PER_NODE=1: nie wiadomo, na którym węźle działał pod, więc kroki 30 i 50 obejmują wszystkie węzły
PER_NODE=0
if [ "$POD_EXISTS" -eq 0 ]; then
  PER_NODE=1
elif [ -z "$NODE" ]; then
  PER_NODE=1
  warn "Pod $NS/$POD istnieje, ale nie ma przypisanego węzła (Pending?); zbieram ze wszystkich węzłów."
  echo "POD BEZ WĘZŁA W CHWILI TRIAGE" >> "$OUT/00-metadata.txt"
fi
POD_UID=$(jp '{.metadata.uid}')
SA=$(jp '{.spec.serviceAccountName}')
CONTAINERS=$(jp '{range .spec.initContainers[*]}{.name}{" "}{end}{range .spec.containers[*]}{.name}{" "}{end}')
CIDS=$(jp '{range .status.initContainerStatuses[*]}{.containerID}{" "}{end}{range .status.containerStatuses[*]}{.containerID}{" "}{end}' | sed 's#[a-z]*://##g')

# --- 10: logi kontenerów ---
for c in $CONTAINERS; do
  collect "10-logs/$c.log" kubectl logs -n "$NS" "$POD" -c "$c" --timestamps
  collect "10-logs/$c.previous.log" kubectl logs -n "$NS" "$POD" -c "$c" --timestamps --previous
done

# --- 20: specyfikacja i stan poda ---
if [ "$POD_EXISTS" -eq 1 ]; then
  collect 20-pod/pod.yaml kubectl get pod -n "$NS" "$POD" -o yaml
  collect 20-pod/describe.txt kubectl describe pod -n "$NS" "$POD"
fi

# --- 30: węzeł ---
NODES=$NODE
[ "$PER_NODE" -eq 0 ] || NODES=$(all_nodes)
for n in $NODES; do
  [ "$NODE_LEVEL" -eq 1 ] || break
  dir=30-node
  [ "$PER_NODE" -eq 0 ] || dir=30-node-$n
  log "Zbieram dowody z węzła $n"
  rc=0; xrc=0; note=""
  # shellcheck disable=SC2086  # CIDS to lista rozdzielona spacjami
  node_exec "$n" bash -s -- "$NS" "$POD" "${POD_UID:--}" $CIDS \
    < "$REPO_ROOT/triage/node-collect.sh" > "$OUT/$dir.tar" 2>> "$LOG.stderr" || rc=$?
  [ "$rc" -eq 0 ] || note="węzeł zwrócił kod $rc"
  # Rozpakowujemy także po błędzie węzła: część dowodów mogła dotrzeć
  if [ -s "$OUT/$dir.tar" ]; then
    mkdir -p "$OUT/$dir"
    tar -xf "$OUT/$dir.tar" -C "$OUT/$dir" 2>> "$LOG.stderr" || xrc=$?
    if [ "$xrc" -ne 0 ]; then
      [ "$rc" -ne 0 ] || rc=$xrc
      note="${note:+$note; }archiwum uszkodzone (tar: kod $xrc), surowe zachowane jako $dir.tar"
      rmdir "$OUT/$dir" 2>/dev/null || true
    fi
  fi
  # Surowe archiwum usuwamy tylko po pełnym sukcesie; inaczej to dowód tego, co przyszło z węzła
  if [ "$rc" -eq 0 ]; then rm -f "$OUT/$dir.tar"
  else warn "zbieranie z węzła $n: ${note} (szczegóły: collection.log.stderr)"
  fi
  printf '%s\trc=%s\t%s/\twęzeł %s%s\n' "$(date -u +%FT%TZ)" "$rc" "$dir" "$n" "${note:+: $note}" >> "$LOG"
done

# --- 40: kontekst klastra ---
collect 40-cluster/events-namespace.txt kubectl get events -n "$NS" --sort-by=.lastTimestamp -o wide
collect 40-cluster/events-all.yaml kubectl get events -A -o yaml
collect 40-cluster/pods-namespace.txt kubectl get pods -n "$NS" -o wide
[ -n "$SA" ] && collect "40-cluster/serviceaccount-$SA.yaml" kubectl get serviceaccount -n "$NS" "$SA" -o yaml
collect 40-cluster/rolebindings.yaml kubectl get rolebindings -n "$NS" -o yaml
collect 40-cluster/clusterrolebindings.yaml kubectl get clusterrolebindings -o yaml
collect 40-cluster/networkpolicies.yaml kubectl get networkpolicies -n "$NS" -o yaml

# --- 50: telemetria ---
# shellcheck disable=SC2016
collect 50-telemetry/audit.log.gz node_raw "$SERVER" sh -c \
  'f=/var/lib/rancher/k3s/server/logs/audit.log; if [ -f "$f" ]; then gzip -c "$f"; else echo "brak audit logu (faza A?)" >&2; exit 3; fi'
# API server rotuje log do plików audit-<czas>.log w tym samym katalogu; bez nich giną starsze zdarzenia.
# Zbieramy je PO bieżącym pliku: rotacja w trakcie triage da najwyżej duplikaty, a nie lukę.
collect 50-telemetry/audit-files.txt node_out "$SERVER" sh -c \
  'ls -l --time-style=full-iso /var/lib/rancher/k3s/server/logs/audit*.log*'
if grep -q '/audit-' "$OUT/50-telemetry/audit-files.txt"; then
  collect 50-telemetry/audit-rotated.tar.gz node_raw "$SERVER" sh -c \
    'cd /var/lib/rancher/k3s/server/logs && tar -czf - audit-*.log*'
fi
if kubectl get ns falco >/dev/null 2>&1; then
  for n in $NODES; do
    FALCO_POD=$(kubectl get pods -n falco -l app.kubernetes.io/name=falco \
      --field-selector "spec.nodeName=$n" -o name 2>/dev/null | head -1)
    if [ -n "$FALCO_POD" ]; then
      collect "50-telemetry/falco-$n.jsonl" kubectl logs -n falco "$FALCO_POD" -c falco
    fi
  done
fi
# Tetragon: czytamy jego własny plik eksportu na dysku węzła (/var/log/tetragon: bieżący i rotowane, 5 × 50 MB).
# `kubectl logs -c export-stdout` daje tylko bieżący plik logu kontenera (kubelet rotuje go co 50 MiB), a po
# wymianie poda Tetragona (np. helm upgrade) traci całą wcześniejszą historię; plik eksportu ją zachowuje.
# Zostają zdarzenia procesów z namespace'u celu i wszystkie trafienia polityk (process_kprobe); całość z węzła
# nie trafia do paczki. Pełna kopia: logi centralne (make central-log).
# shellcheck disable=SC2016  # zmienne rozwija powłoka na węźle
TETRAGON_FILTER='ns=$1
set -- /var/log/tetragon/tetragon*.log*
[ -e "$1" ] || { echo "brak pliku eksportu Tetragona na węźle (/var/log/tetragon)" >&2; exit 3; }
for f in "$@"; do case $f in *.gz) zcat "$f" ;; *) cat "$f" ;; esac; done |
  grep -E -e "\"process_kprobe\": ?[{]" -e "\"namespace\": ?\"$ns\"" | gzip -c'
if kubectl get ns tetragon >/dev/null 2>&1; then
  for n in $NODES; do
    collect "50-telemetry/tetragon-$n.jsonl.gz" node_raw "$n" sh -c "$TETRAGON_FILTER" sh "$NS"
  done
fi
# Logi centralne (detection/central-log): logi kontenerów poda, także już usuniętego, oraz stan łańcucha sum
CENTRAL_DIR=${CENTRAL_DIR:-$REPO_ROOT/evidence/central}
if [ -f "$CENTRAL_DIR/ledger.tsv" ]; then
  collect 50-telemetry/central-containers.jsonl \
    python3 "$REPO_ROOT/detection/central-log/collector.py" extract --dir "$CENTRAL_DIR" --ns "$NS" --pod "$POD"
  collect 50-telemetry/central-verify.txt \
    python3 "$REPO_ROOT/detection/central-log/collector.py" verify --live --dir "$CENTRAL_DIR"
fi

# --- Sumy kontrolne i paczka ---
{ echo "koniec (UTC):  $(date -u +%Y%m%dT%H%M%SZ)"; } >> "$OUT/00-metadata.txt"
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
# Pliki z archiwum węzła mają prawa nadane przez node-collect.sh, a nie przez atakującego (oryginalne prawa
# plików kontenera są w zagnieżdżonych *-upperdir.tar, których nie rozpakowujemy). Plik z prawami 000
# zatrzymałby liczenie sum i pakowanie, więc właściciel dostaje prawo odczytu do wszystkiego.
chmod -R u+rwX "$OUT"
(cd "$OUT" && find . -type f | LC_ALL=C sort | while IFS= read -r f; do sha256 "$f"; done > "$OUT.sums.tmp")
mv "$OUT.sums.tmp" "$OUT/SHA256SUMS"
tar -C "$(dirname "$OUT")" -czf "$OUT.tar.gz" "$(basename "$OUT")"
(cd "$(dirname "$OUT")" && sha256 "$(basename "$OUT").tar.gz" > "$(basename "$OUT").tar.gz.sha256")
log "Gotowe: ${OUT#"$REPO_ROOT"/}.tar.gz"
cat "$OUT.tar.gz.sha256"
