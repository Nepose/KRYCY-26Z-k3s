# shellcheck shell=bash
# Wspólne funkcje scenariuszy ataku (K.2). Sourcowane przez scenarios/*/run.sh.
#
# Rozdzielamy dwie tożsamości, żeby audit log pokazywał, KTO atakował:
#   kubectl      — administrator labu (przygotowanie ofiary, obserwacja, sprzątanie),
#   as_attacker  — konto przejęte przez atakującego: ServiceAccount z wąskim Role (attacker.yaml).
# shellcheck source=infra/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../infra/lib.sh"
need kubectl
export KUBECONFIG=${KUBECONFIG:-$KUBECONFIG_PATH}
ATTACKER_KUBECONFIG=""

# attacker_login NAMESPACE SA — kubeconfig atakującego z krótkim tokenem SA (.kube/ jest poza gitem).
attacker_login() {
  local ns=$1 sa=$2 token who want="system:serviceaccount:$1:$2"
  ATTACKER_KUBECONFIG="$REPO_ROOT/.kube/attacker-$ns.config"
  mkdir -p "$REPO_ROOT/.kube"
  token=$(kubectl create token -n "$ns" "$sa" --duration=1h)
  # Adres API i CA bierzemy z kubeconfigu admina, ale jego poświadczenia usuwamy
  (umask 077; kubectl config view --raw --minify --flatten > "$ATTACKER_KUBECONFIG")
  as_attacker config unset users >/dev/null
  as_attacker config set-credentials attacker --token="$token" >/dev/null
  as_attacker config set-context --current --user=attacker >/dev/null
  # Bez tej kontroli pomyłka w kubeconfigu po cichu dałaby atak z konta admina
  who=$(as_attacker auth whoami -o jsonpath='{.status.userInfo.username}')
  [ "$who" = "$want" ] || die "atakujący działa jako '$who', a powinien jako '$want'"
  log "atakujący: $who"
}

as_attacker() {
  [ -n "$ATTACKER_KUBECONFIG" ] || die "brak tożsamości atakującego (najpierw attacker_login)"
  KUBECONFIG=$ATTACKER_KUBECONFIG kubectl "$@"
}

# after_delete NAMESPACE POD — przypomnienie o drugim pomiarze, już bez poda.
after_delete() {
  log "pod $2 usunięty. Drugi pomiar (co zostało): make triage NS=$1 POD=$2"
}
