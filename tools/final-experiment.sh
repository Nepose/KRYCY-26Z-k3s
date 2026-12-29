#!/usr/bin/env bash
# Pomiar końcowy (K.2, K.3, K.4, K.8): świeży klaster, faza A, potem faza B, wszystkie scenariusze.
# Protokół i uzasadnienie kroków: docs/experiment-protocol.md
#
# Użycie:
#   tools/final-experiment.sh --plan      kroki, parametry i szacowany czas; niczego nie zmienia
#   tools/final-experiment.sh --rebuild   pełny przebieg. USUWA VM-ki labu (k3s-server, k3s-agent-1)
#                                         razem z dowodami, które na nich zostały
# Zmienne:
#   DELAY=180        po ilu sekundach od usunięcia poda mierzyć (wszystkie scenariusze)
#   LONG_SC=1        scenariusz z dodatkowym, długim pomiarem
#   LONG_DELAY=3900  długi pomiar: 65 min, czyli dłużej niż domyślne 1 h życia eventów w fazie A
#   TETRAGON=1       w fazie B także Tetragon (K.8); 0 = tylko Falco
#
# Wynik: evidence/koncowy-<czas UTC>/ (poza gitem: paczki zawierają tokeny i sekrety demo)
#   00-przebieg.txt       commit, wersje narzędzi, czasy kroków
#   faza-A-*/ faza-B-*/   przebiegi tools/experiment.sh (summary.tsv, logi kroków, osie czasu)
#   central/              logi wysłane z węzłów w fazie B (odbiornik detection/central-log)
#   faza-B-zasoby.txt     zużycie CPU/RAM komponentów, wolumen audit logu
# Logi kroków klastra (up, phase-b, falco, …) trafiają przez make rec do docs/logs/.
# shellcheck source=infra/lib.sh
source "$(dirname "$0")/../infra/lib.sh"
export KUBECONFIG=$KUBECONFIG_PATH    # .kube/config labu; make up tworzy go od nowa
DELAY=${DELAY:-180}
LONG_SC=${LONG_SC:-1}
LONG_DELAY=${LONG_DELAY:-3900}
TETRAGON=${TETRAGON:-1}
OTHER_SC=$(for s in 1 2 3 4; do [ "$s" = "$LONG_SC" ] || printf '%s ' "$s"; done)
OTHER_SC=${OTHER_SC% }

plan() {
  local minutes=$(( 4 + 2 * (6 * 3 + 5 + LONG_DELAY / 60) + 6 ))
  cat <<EOF
Pomiar końcowy, szacowany czas: około $((minutes / 60)) h $((minutes % 60)) min
  0. kontrola: kod labu zacommitowany, wersje narzędzi, miejsce na dysku
  1. usunięcie i odtworzenie VM-ek $(all_nodes) (make down, make up)            ~4 min
  2. faza A: scenariusze $OTHER_SC (pomiar po ${DELAY} s),
             scenariusz $LONG_SC (pomiar po ${DELAY} s i po ${LONG_DELAY} s)            ~$(( 6 * 3 + 5 + LONG_DELAY / 60 )) min
  3. faza B: make phase-b, falco, central-log$([ "$TETRAGON" = 1 ] && echo ", tetragon"), test          ~6 min
  4. faza B: jak w kroku 2                                                     ~$(( 6 * 3 + 5 + LONG_DELAY / 60 )) min
  5. zasoby i wolumen audit logu, weryfikacja łańcucha sum logów centralnych
Niczego poza VM-kami $(all_nodes) skrypt nie usuwa.
EOF
}

case ${1:-} in
  --plan) plan; exit 0 ;;
  --rebuild) ;;
  *) echo "Użycie: $0 --plan | --rebuild" >&2; exit 2 ;;
esac

need kubectl
need helm
need python3
[ "$TRANSPORT" != lima ] || need limactl

# --- 0. Kontrola: pomiar musi mieć znany, odtwarzalny stan kodu ---
git -C "$REPO_ROOT" diff --quiet HEAD -- infra detection scenarios triage tools tests Makefile \
  || die "niezacommitowane zmiany w kodzie labu; pomiar musi odpowiadać konkretnemu commitowi"
COMMIT=$(git -C "$REPO_ROOT" rev-parse --short HEAD)
PUSHED=tak
[ -n "$(git -C "$REPO_ROOT" branch -r --contains HEAD 2>/dev/null)" ] || PUSHED=nie
free_gb=$(df -Pk "$REPO_ROOT" | awk 'NR==2 {print int($4 / 1024 / 1024)}')
[ "$free_gb" -ge 5 ] || die "za mało miejsca na dysku: ${free_gb} GB (potrzeba co najmniej 5 GB)"

RUN="$REPO_ROOT/evidence/koncowy-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$RUN"
export CENTRAL_DIR="$RUN/central"    # odbiornik logów i triage (wycinki z logów centralnych)
P="$RUN/00-przebieg.txt"
mark() { printf '%s  %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$P" >&2; }
{
  echo "commit:      $COMMIT (na GitHubie: $PUSHED)"
  echo "parametry:   DELAY=$DELAY LONG_SC=$LONG_SC LONG_DELAY=$LONG_DELAY TETRAGON=$TETRAGON TRANSPORT=$TRANSPORT"
  echo "host:        $(uname -sm), $(sw_vers -productVersion 2>/dev/null || uname -r)"
  echo "kubectl:     $(kubectl version --client 2>/dev/null | head -1)"
  echo "helm:        $(helm version --short 2>/dev/null)"
  [ "$TRANSPORT" != lima ] || echo "lima:        $(limactl --version 2>/dev/null)"
  echo "versions:    $(grep -E '^[A-Z_]+=' "$REPO_ROOT/infra/versions.env" | tr '\n' ' ')"
  echo
} > "$P"
[ "$PUSHED" = tak ] || warn "commit $COMMIT nie jest na GitHubie: pomiar będzie trudniej odtworzyć"

rec() { mark "make rec T=$1"; make -C "$REPO_ROOT" --no-print-directory rec T="$1" || die "krok $1 nie powiódł się"; }

# measure FAZA — wszystkie scenariusze w bieżącej fazie; długi pomiar na końcu, żeby nie wstrzymywał reszty
measure() {
  mark "faza $1: scenariusze $OTHER_SC, pomiar po $DELAY s"
  EXP_DIR="$RUN/faza-$1-sc${OTHER_SC// /}" SC="$OTHER_SC" DELAYS="$DELAY" "$REPO_ROOT/tools/experiment.sh" \
    || die "faza $1, scenariusze $OTHER_SC: przerwane"
  mark "faza $1: scenariusz $LONG_SC, pomiary po $DELAY s i $LONG_DELAY s"
  EXP_DIR="$RUN/faza-$1-sc$LONG_SC" SC="$LONG_SC" DELAYS="$DELAY $LONG_DELAY" "$REPO_ROOT/tools/experiment.sh" \
    || die "faza $1, scenariusz $LONG_SC: przerwane"
}
audit_size() {
  node_out "$SERVER" sh -c 'cat /var/lib/rancher/k3s/server/logs/audit*.log 2>/dev/null | wc -lc' | awk '{print $1, $2}'
}

# --- 1. Świeży klaster ---
mark "start; VM-ki do odtworzenia: $(all_nodes)"
"$REPO_ROOT/detection/central-log/install.sh" --stop || true   # odbiornik z poprzednich przebiegów (dane zostają)
mark "make down"
"$REPO_ROOT/infra/down.sh" -y
rec up

# --- 2. Faza A ---
measure A

# --- 3. Faza B ---
rec phase-b
rec falco
rec central-log
[ "$TETRAGON" != 1 ] || rec tetragon
rec test
read -r a_lines a_bytes <<< "$(audit_size)"; a_time=$(date +%s)

# --- 4. Faza B: pomiar ---
measure B

# --- 5. Zasoby, wolumen audit logu, integralność logów centralnych ---
read -r b_lines b_bytes <<< "$(audit_size)"; b_time=$(date +%s)
{
  echo "# Zasoby po fazie B ($(date -u +%FT%TZ))"
  kubectl top nodes 2>&1
  echo
  kubectl top pods -A 2>&1
  echo
  echo "# Audit log w trakcie pomiaru fazy B"
  echo "zdarzeń: $((b_lines - a_lines)), bajtów: $((b_bytes - a_bytes)), czas: $((b_time - a_time)) s"
  echo "na godzinę: $(( (b_bytes - a_bytes) * 3600 / (b_time - a_time) / 1024 )) KiB, $(( (b_lines - a_lines) * 3600 / (b_time - a_time) )) zdarzeń"
  echo
  echo "# Łańcuch sum logów centralnych (ostatnie ogniwo zapisz poza katalogiem dowodów)"
  python3 "$REPO_ROOT/detection/central-log/collector.py" verify --dir "$CENTRAL_DIR" 2>&1
} > "$RUN/faza-B-zasoby.txt"
mark "koniec"
cat "$RUN/faza-B-zasoby.txt"
log "Gotowe: ${RUN#"$REPO_ROOT"/}"
limactl list 2>/dev/null || true
