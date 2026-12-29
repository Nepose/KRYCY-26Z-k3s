#!/usr/bin/env bash
# Test triage/triage.sh bez klastra: na początku PATH stoją atrapy kubectl i limactl.
# Użycie: tests/unit/test_triage.sh   (kod wyjścia != 0, jeśli któraś asercja nie przeszła)
# TRIAGE_ROOT=katalog testuje kopię repo (triage/ i infra/), np. celowo zepsutą.
# Część węzłowa (node-collect.sh) nie jest tu uruchamiana: atrapa limactl odsyła gotowe archiwum tar.
set -euo pipefail

TRIAGE_ROOT=${TRIAGE_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
TMP=$(mktemp -d)
# chmod przed rm: przypadek "wezel-zamkniety" może zostawić katalogi bez praw (gdy triage ich nie naprawi)
trap 'chmod -R u+rwX "$TMP" 2>/dev/null; rm -rf "$TMP"' EXIT
CHECKS=0; FAILED=0

ok()  { CHECKS=$((CHECKS + 1)); printf '  OK   %s\n' "$*"; }
bad() { CHECKS=$((CHECKS + 1)); FAILED=$((FAILED + 1)); printf '  FAIL %s\n' "$*" >&2; }

# check OPIS POLECENIE... — asercja: polecenie ma się powieść
check() {
  local what=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what (polecenie: $*)"; fi
}
# check_not OPIS POLECENIE... — asercja: polecenie ma się nie powieść
check_not() {
  local what=$1; shift
  if "$@" >/dev/null 2>&1; then bad "$what (polecenie: $*)"; else ok "$what"; fi
}
sha_check() { if command -v sha256sum >/dev/null; then sha256sum -c "$1"; else shasum -a 256 -c "$1"; fi; }

# --- Atrapy ---
mkdir -p "$TMP/bin"
cat > "$TMP/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
# Atrapa kubectl. Sterowanie: STUB_POD=1|0, STUB_FALCO=1|0, STUB_FAIL=fragment polecenia, które ma się nie udać,
# STUB_NODELESS=1: pod istnieje, ale nie ma węzła ani kontenerów (Pending).
set -euo pipefail
echo "kubectl $*" >> "$STUB_CALLS"
if [ -n "${STUB_FAIL:-}" ]; then
  case "$*" in *"$STUB_FAIL"*) echo "atrapa: wymuszony błąd" >&2; exit 7 ;; esac
fi
case "$*" in
  "config current-context") echo atrapa ;;
  version) echo "Client Version: atrapa" ;;
  "get ns falco") [ "$STUB_FALCO" = 1 ] ;;
  "get ns tetragon") [ "${STUB_TETRAGON:-0}" = 1 ] ;;
  "get pods -n falco "*)
    node=${*##*spec.nodeName=}; echo "pod/falco-${node%% *}" ;;
  "logs -n falco "*) echo '{"rule":"atrapa"}' ;;
  "get pod -n lab ofiara"*)
    [ "$STUB_POD" = 1 ] || { echo 'pods "ofiara" not found' >&2; exit 1; }
    case "$*" in
      *nodeName*) [ "${STUB_NODELESS:-0}" = 1 ] || printf 'wezel-1' ;;
      *metadata.uid*) printf '11111111-2222-3333-4444-555555555555' ;;
      *serviceAccountName*) printf 'default' ;;
      *containerStatuses*) [ "${STUB_NODELESS:-0}" = 1 ] || printf 'containerd://aaaabbbbccccdddd ' ;;
      *initContainers*) printf 'tool ' ;;
      *"-o yaml"*) echo "kind: Pod" ;;
    esac ;;
  "describe pod -n lab ofiara") echo "Name: ofiara" ;;
  "logs -n lab ofiara "*--previous) echo "previous terminated container not found" >&2; exit 1 ;;
  "logs -n lab ofiara "*) echo "log kontenera" ;;
  "get events "*|"get pods -n lab "*|"get serviceaccount "*|"get rolebindings "*|"get clusterrolebindings "*|"get networkpolicies "*)
    echo "atrapa: $*" ;;
  *) echo "kubectl $*" >> "$STUB_UNKNOWN"; exit 99 ;;
esac
STUB
cat > "$TMP/bin/limactl" <<'STUB'
#!/usr/bin/env bash
# Atrapa limactl shell --workdir / WĘZEŁ sudo POLECENIE...
# Sterowanie: STUB_AUDIT=1|0, STUB_ROTATED=1|0, STUB_NODE_FAIL=węzeł, na którym zbieranie ma się nie udać,
# STUB_NODE_MODE=corrupt (zamiast tar śmieci, kod 0) | locked (w archiwum plik i katalog z prawami 000).
set -euo pipefail
echo "limactl $*" | tr '\n' ' ' >> "$STUB_CALLS"; echo >> "$STUB_CALLS"
if [ "$1 $2 $3 $5" != "shell --workdir / sudo" ]; then echo "limactl $*" >> "$STUB_UNKNOWN"; exit 99; fi
node=$4; shift 5
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
logs=/var/lib/rancher/k3s/server/logs
case "$*" in
  */set-phase.sh\ status) echo B ;;
  "bash -s -- "*)
    grep -q 'crictl' || { echo "atrapa: na stdin nie przyszedł node-collect.sh" >&2; exit 98; }
    if [ "${STUB_NODE_FAIL:-}" = "$node" ]; then echo "atrapa: węzeł $node padł" >&2; exit 5; fi
    echo "$node" > "$W/hostname.txt"; echo "$*" > "$W/args.txt"
    case "${STUB_NODE_MODE:-}" in
      corrupt) printf 'to nie jest archiwum tar\n' ;;
      locked)
        # Prawa 000 ustawiamy w samym archiwum: zwykły użytkownik nie spakowałby nieczytelnych plików
        python3 - "$W" <<'PY'
import io, os, sys, tarfile
w = sys.argv[1]
out = tarfile.open(fileobj=sys.stdout.buffer, mode="w|")
for name in ("hostname.txt", "args.txt"):
    out.add(os.path.join(w, name), arcname=name)
def member(name, data, mode, kind=tarfile.REGTYPE):
    info = tarfile.TarInfo(name); info.mode = mode; info.type = kind; info.size = len(data)
    out.addfile(info, io.BytesIO(data) if data else None)
member("zamkniety", b"", 0o000, tarfile.DIRTYPE)
member("zamkniety/plik.txt", b"tajne\n", 0o644)
member("bez-praw.txt", b"x\n", 0o000)
out.close()
PY
        ;;
      *) tar -C "$W" -cf - hostname.txt args.txt ;;
    esac ;;
  "sh -c "*"/var/log/tetragon"*)
    # filtr Tetragona: ostatni argument to namespace celu
    echo "{\"process_kprobe\":{\"process\":{\"pod\":{\"namespace\":\"${!#}\"}}},\"node_name\":\"$node\"}" | gzip -c ;;
  "sh -c "*"gzip -c"*)
    [ "$STUB_AUDIT" = 1 ] || { echo "brak audit logu (faza A?)" >&2; exit 3; }
    echo '{"auditID":"biezacy"}' | gzip -c ;;
  "sh -c ls -l "*)
    [ "$STUB_AUDIT" = 1 ] || { echo "ls: cannot access" >&2; exit 2; }
    echo "-rw------- 1 root root 10 2026-01-02 10:00:00 +0000 $logs/audit.log"
    [ "$STUB_ROTATED" = 0 ] || echo "-rw------- 1 root root 10 2026-01-01 10:00:00 +0000 $logs/audit-2026-01-01T10-00-00.000.log" ;;
  "sh -c "*"tar -czf - audit-"*)
    echo '{"auditID":"rotowany"}' > "$W/audit-2026-01-01T10-00-00.000.log"
    tar -C "$W" -czf - audit-2026-01-01T10-00-00.000.log ;;
  *) echo "limactl $node $*" >> "$STUB_UNKNOWN"; exit 99 ;;
esac
STUB
chmod +x "$TMP/bin/kubectl" "$TMP/bin/limactl"

export PATH="$TMP/bin:$PATH" KUBECONFIG="$TMP/nie-ma-takiego-kubeconfigu"
export TRANSPORT=lima SERVER=wezel-0 AGENTS=wezel-1
export STUB_CALLS="$TMP/calls.log" STUB_UNKNOWN="$TMP/unknown.log"
# Domyślnie triage czyta evidence/central z repo, czyli prawdziwe logi tej stacji; test ich nie dotyka
export CENTRAL_DIR="$TMP/brak-logow-centralnych"
if [ "$(command -v kubectl)" != "$TMP/bin/kubectl" ] || [ "$(command -v limactl)" != "$TMP/bin/limactl" ]; then
  echo "BŁĄD: atrapy nie są pierwsze na PATH, przerywam, żeby nie dotknąć prawdziwego klastra" >&2; exit 1
fi

# run_case NAZWA [ZMIENNA=WARTOŚĆ...] [-- ARGUMENTY TRIAGE...] — triage do $TMP/NAZWA, wyniki wspólne dla każdej paczki
run_case() {
  local name=$1 rc=0; shift
  local vars=(STUB_POD=1 STUB_FALCO=1 STUB_AUDIT=1 STUB_ROTATED=0) extra=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do vars+=("$1"); shift; done
  [ $# -eq 0 ] || { shift; extra=("$@"); }
  P="$TMP/$name/paczka"
  mkdir -p "$TMP/$name"
  : > "$STUB_CALLS"; : > "$STUB_UNKNOWN"
  echo "[$name]"
  env "${vars[@]}" "$TRIAGE_ROOT/triage/triage.sh" -n lab -p ofiara -o "$P" ${extra[@]+"${extra[@]}"} \
    > "$TMP/$name/stdout" 2> "$TMP/$name/stderr" </dev/null || rc=$?
  if [ "$rc" -eq 0 ]; then ok "triage kończy się kodem 0"; else bad "triage zakończony kodem $rc"; sed 's/^/       /' "$TMP/$name/stderr" >&2; fi
  check "są SHA256SUMS i archiwum" test -s "$P/SHA256SUMS" -a -s "$P.tar.gz" -a -s "$P.tar.gz.sha256"
  check "SHA256SUMS się zgadza" sums_ok "$P"
  check "SHA256SUMS obejmuje każdy plik" sums_complete "$P"
  check "suma archiwum się zgadza" archive_ok "$P"
  check "archiwum zawiera to samo co katalog" archive_same "$P"
  check_not "żadnego nieznanego wywołania kubectl/limactl" test -s "$STUB_UNKNOWN"
  # "Skrypt tylko czyta": żadnych poleceń zmieniających klaster ani exec do kontenera
  check_not "kubectl tylko czyta" grep -vE '^(limactl|kubectl (get|describe|logs|version|config current-context)( |$))' "$STUB_CALLS"
}
sums_ok() { (cd "$1" && sha_check SHA256SUMS); }
sums_complete() {
  local files sums
  files=$(cd "$1" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort)
  sums=$(sed 's/^[0-9a-f]* [ *]//' "$1/SHA256SUMS" | grep -v '^\./SHA256SUMS$' | LC_ALL=C sort)
  [ -n "$files" ] && [ "$files" = "$sums" ]
}
archive_ok() { (cd "$(dirname "$1")" && sha_check "$(basename "$1").tar.gz.sha256"); }
archive_same() {
  rm -rf "$1.unpacked" && mkdir "$1.unpacked" && tar -xzf "$1.tar.gz" -C "$1.unpacked" \
    && diff -r "$1" "$1.unpacked/$(basename "$1")"
}
step_rc() { grep -qF "$(printf '\trc=%s\t%s\t' "$2" "$3")" "$1/collection.log"; }   # PACZKA KOD PLIK

# --- Przypadki ---
run_case pod-istnieje
check "logi kontenera" grep -q "log kontenera" "$P/10-logs/tool.log"
check "brak poprzednich logów odnotowany jako rc=1" step_rc "$P" 1 10-logs/tool.previous.log
check "specyfikacja poda" grep -q "kind: Pod" "$P/20-pod/pod.yaml"
check "dowody z węzła poda w 30-node/" grep -qx wezel-1 "$P/30-node/hostname.txt"
check "node-collect dostaje UID i ID kontenera bez prefiksu" \
  grep -qx "bash -s -- lab ofiara 11111111-2222-3333-4444-555555555555 aaaabbbbccccdddd" "$P/30-node/args.txt"
check_not "nie ma katalogów 30-node-<węzeł>" ls -d "$P"/30-node-*
check_not "nie zostaje plik pośredni .tar" ls "$P"/30-node.tar
check "service account" test -s "$P/40-cluster/serviceaccount-default.yaml"
check "audit log" gzip -t "$P/50-telemetry/audit.log.gz"
check_not "bez rotowanych audit logów" test -e "$P/50-telemetry/audit-rotated.tar.gz"
check "Falco z węzła poda" test -s "$P/50-telemetry/falco-wezel-1.jsonl"
check_not "Falco z innego węzła nie jest zbierany" test -e "$P/50-telemetry/falco-wezel-0.jsonl"
check_not "metadane nie twierdzą, że poda nie było" grep -q "POD NIE ISTNIAŁ" "$P/00-metadata.txt"
check "metadane: cel" grep -qE '^cel: +pod lab/ofiara$' "$P/00-metadata.txt"
check "metadane: faza" grep -qE '^faza labu: +B$' "$P/00-metadata.txt"

run_case pod-usuniety STUB_POD=0
check "metadane: POD NIE ISTNIAŁ" grep -qx "POD NIE ISTNIAŁ W CHWILI TRIAGE" "$P/00-metadata.txt"
for n in wezel-0 wezel-1; do
  check "dowody w 30-node-$n/" grep -qx "$n" "$P/30-node-$n/hostname.txt"
  check "node-collect na $n dostaje '-' zamiast UID" grep -qx "bash -s -- lab ofiara -" "$P/30-node-$n/args.txt"
  check "Falco z $n" test -s "$P/50-telemetry/falco-$n.jsonl"
done
check_not "nie ma 30-node/" test -e "$P/30-node"
check_not "nie ma logów ani specyfikacji poda" test -e "$P/10-logs" -o -e "$P/20-pod"

run_case bez-audit-logu STUB_AUDIT=0 STUB_FALCO=0
check "brak audit logu odnotowany jako rc=3" step_rc "$P" 3 50-telemetry/audit.log.gz
check "przyczyna w collection.log.stderr" grep -q "brak audit logu" "$P/collection.log.stderr"
check "ostrzeżenie na ekranie" grep -q "audit.log.gz" "$TMP/bez-audit-logu/stderr"
check_not "bez rotowanych audit logów" test -e "$P/50-telemetry/audit-rotated.tar.gz"
check_not "bez plików Falco" ls "$P"/50-telemetry/falco-*

run_case audit-rotowany STUB_ROTATED=1
check "krok rotacji udany" step_rc "$P" 0 50-telemetry/audit-rotated.tar.gz
check "bieżący i rotowany log to osobne pliki" test -s "$P/50-telemetry/audit.log.gz" -a -s "$P/50-telemetry/audit-rotated.tar.gz"
check "archiwum zawiera rotowany log" \
  sh -c "tar -xzOf '$P/50-telemetry/audit-rotated.tar.gz' audit-2026-01-01T10-00-00.000.log | grep -q rotowany"

run_case krok-z-bledem "STUB_FAIL=get networkpolicies"
check "błąd kroku w collection.log" step_rc "$P" 7 40-cluster/networkpolicies.yaml
check "stderr kroku zachowany" grep -q "wymuszony błąd" "$P/collection.log.stderr"
check "następne kroki wykonane" step_rc "$P" 0 50-telemetry/audit.log.gz
check "metadane domknięte" grep -q "^koniec (UTC):" "$P/00-metadata.txt"

run_case wezel-z-bledem STUB_POD=0 STUB_NODE_FAIL=wezel-0
check "błąd węzła w collection.log" step_rc "$P" 5 30-node-wezel-0/
check "drugi węzeł zebrany" grep -qx wezel-1 "$P/30-node-wezel-1/hostname.txt"

# Węzeł zwrócił kod 0, ale zamiast archiwum śmieci: to nie może wyglądać na sukces
run_case wezel-uszkodzony STUB_NODE_MODE=corrupt
check_not "uszkodzone archiwum nie jest rc=0" step_rc "$P" 0 30-node/
check "wpis 30-node/ w collection.log" grep -qF "$(printf '\t30-node/\t')" "$P/collection.log"
check "surowe archiwum zachowane jako dowód" grep -q "to nie jest archiwum tar" "$P/30-node.tar"
check "ostrzeżenie na ekranie" grep -q "uszkodzone" "$TMP/wezel-uszkodzony/stderr"

# Pliki bez praw odczytu w archiwum z węzła nie mogą zatrzymać pakowania ani sum
run_case wezel-zamkniety STUB_NODE_MODE=locked
check "krok węzła udany" step_rc "$P" 0 30-node/
check "plik z zamkniętego katalogu czytelny" grep -qx tajne "$P/30-node/zamkniety/plik.txt"
check "plik bez praw czytelny" grep -qx x "$P/30-node/bez-praw.txt"

# Tetragon i logi centralne: zdarzenia z węzła poda, logi poda z odbiornika i stan łańcucha sum
CENTRAL="$TMP/central"
python3 - "$CENTRAL" <<'PY'
import hashlib, json, os, sys
base = sys.argv[1]
os.makedirs(os.path.join(base, "wezel-1"))
lines = [{"log": "linia ofiary", "kubernetes": {"namespace_name": "lab", "pod_name": "ofiara"}},
         {"log": "inny pod", "kubernetes": {"namespace_name": "lab", "pod_name": "sasiad"}}]
data = "".join(json.dumps(x) + "\n" for x in lines).encode()
with open(os.path.join(base, "wezel-1", "containers.jsonl"), "wb") as f:
    f.write(data)
digest = hashlib.sha256(data).hexdigest()
link = hashlib.sha256(("0" * 64 + digest).encode()).hexdigest()
with open(os.path.join(base, "ledger.tsv"), "w") as f:
    f.write("\t".join(["2026-01-02T10:00:00.000+00:00", "192.0.2.1", "wezel-1", "containers",
                       str(len(data)), digest, link]) + "\n")
PY
run_case telemetria-tetragon-central STUB_TETRAGON=1 "CENTRAL_DIR=$CENTRAL"
check "Tetragon z węzła poda" sh -c "gzip -dc '$P/50-telemetry/tetragon-wezel-1.jsonl.gz' | grep -q '\"namespace\":\"lab\"'"
check_not "Tetragon z innego węzła nie jest zbierany" test -e "$P/50-telemetry/tetragon-wezel-0.jsonl.gz"
check "logi centralne: linia ofiary" grep -q "linia ofiary" "$P/50-telemetry/central-containers.jsonl"
check_not "logi centralne: bez innych podów" grep -q "inny pod" "$P/50-telemetry/central-containers.jsonl"
check "logi centralne: łańcuch sum bez błędów" grep -q "błędów: 0" "$P/50-telemetry/central-verify.txt"
check_not "bez CENTRAL_DIR w innych przypadkach nie ma plików central" test -e "$TMP/pod-istnieje/paczka/50-telemetry/central-verify.txt"

# Pod istnieje, ale nie ma węzła (Pending): nie wolno po cichu pominąć węzłów
run_case pod-bez-wezla STUB_NODELESS=1
check "metadane: POD BEZ WĘZŁA" grep -q "POD BEZ WĘZŁA" "$P/00-metadata.txt"
for n in wezel-0 wezel-1; do
  check "dowody w 30-node-$n/" grep -qx "$n" "$P/30-node-$n/hostname.txt"
  check "Falco z $n" test -s "$P/50-telemetry/falco-$n.jsonl"
done
check "ostrzeżenie na ekranie" grep -q "nie ma przypisanego węzła" "$TMP/pod-bez-wezla/stderr"

run_case bez-wezla -- --no-node
check_not "--no-node: nie ma dowodów z węzła" ls -d "$P"/30-node*
check_not "--no-node: nic nie uruchomiono na węźle" grep -q 'bash -s --' "$STUB_CALLS"

echo "[użycie]"
check_not "brak argumentów to błąd" "$TRIAGE_ROOT/triage/triage.sh"
check_not "nieznana opcja to błąd" "$TRIAGE_ROOT/triage/triage.sh" -n lab -p ofiara --exec

if [ "$FAILED" -eq 0 ]; then echo "Wszystkie asercje OK ($CHECKS)"; else echo "Nie przeszło: $FAILED z $CHECKS" >&2; exit 1; fi
