#!/usr/bin/env bash
# Część węzłowa triage (X.3). triage.sh przesyła ten skrypt na stdin węzła i uruchamia jako root:
#   bash -s -- NAMESPACE POD POD_UID [CONTAINER_ID...]
# POD_UID "-" = nieznany (pod już nie istnieje): szukamy pozostałych logów po samej nazwie.
# Wynik: archiwum tar na stdout. Wszystkie komunikaty idą na stderr.
set -uo pipefail
NS=$1; POD=$2; POD_UID=$3; shift 3
T=$(mktemp -d)
exec 3>&1 1>&2          # fd 3 = strumień tar; zwykłe wyjście na stderr

c() { local f=$1; shift; "$@" > "$T/$f" 2>&1 || echo "rc=$? $*" >> "$T/errors.txt"; }

c date-utc.txt date -u +%FT%T.%NZ
c uname.txt uname -a
c crictl-pods.txt k3s crictl pods
c crictl-ps-a.txt k3s crictl ps -a

# Logi poda prosto z dysku węzła (z rotowanymi plikami i poprzednimi instancjami kontenerów)
logs=()
for d in "/var/log/pods/${NS}_${POD}_"*; do
  [ -d "$d" ] || continue
  if [ "$POD_UID" = - ] || [ "${d##*_}" = "$POD_UID" ]; then logs+=("$(basename "$d")"); fi
done
[ "${#logs[@]}" -gt 0 ] && tar -C /var/log/pods -cf "$T/var-log-pods.tar" "${logs[@]}"

for id in "$@"; do
  s=${id:0:13}
  c "container-$s-inspect.json" k3s crictl inspect "$id"
  pid=$(k3s crictl inspect -o go-template --template '{{.info.pid}}' "$id" 2>/dev/null)
  if [ -z "$pid" ] || [ "$pid" = 0 ] || [ ! -d "/proc/$pid" ]; then
    echo "kontener $s nie działa, pomijam procesy, sieć i FS" >> "$T/errors.txt"
    continue
  fi
  # Procesy w przestrzeni nazw PID kontenera
  ns=$(readlink "/proc/$pid/ns/pid")
  {
    printf 'PID\tPPID\tUID\tEXE\tCMDLINE\n'
    for p in /proc/[0-9]*; do
      [ "$(readlink "$p/ns/pid" 2>/dev/null)" = "$ns" ] || continue
      printf '%s\t%s\t%s\t%s\t%s\n' "${p#/proc/}" \
        "$(awk '/^PPid:/{print $2}' "$p/status" 2>/dev/null)" \
        "$(awk '/^Uid:/{print $2}' "$p/status" 2>/dev/null)" \
        "$(readlink "$p/exe" 2>/dev/null)" \
        "$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)"
    done
  } > "$T/container-$s-processes.tsv"
  # Połączenia sieciowe widziane z przestrzeni nazw sieci kontenera
  c "container-$s-sockets.txt" nsenter -t "$pid" -n ss -tunap
  # Zmienne środowiskowe procesu głównego (scenariusz 4; dane wrażliwe!)
  tr '\0' '\n' < "/proc/$pid/environ" > "$T/container-$s-environ.txt" 2>/dev/null
  # Zapisywalna warstwa overlayfs = wszystko, co zmieniono w FS kontenera (np. podrzucone binarki)
  upper=$(grep -o 'upperdir=[^,]*' "/proc/$pid/mountinfo" | head -1 | cut -d= -f2)
  [ -n "$upper" ] && [ -d "$upper" ] && tar -C "$upper" -cf "$T/container-$s-upperdir.tar" .
done

# Pliki hosta zmienione w ostatnich 24 h: skutki ucieczki z kontenera (np. marker ze scenariusza 1).
# Szukamy po ctime, bo mtime atakujący łatwo podrobi (touch -d). Bez warstw kontenerów i logów.
{
  printf 'CTIME\tMTIME\tUSER\tMODE\tSIZE\tPATH\n'
  find / -xdev \( -path /var/lib/rancher/k3s/agent/containerd -o -path /var/lib/kubelet/pods \
    -o -path /var/log -o -path "$T" \) -prune -o -type f -cmin -1440 \
    -printf '%C+\t%T+\t%u\t%m\t%s\t%p\n'
} > "$T/host-recent-files.tsv" 2>> "$T/errors.txt"

c journal-k3s.txt journalctl -u k3s -u k3s-agent --since "-24h" -o short-iso-precise --no-pager

# Kod wyjścia skryptu to kod tar: bez tego błąd pakowania ginąłby za udanym rm
tar -C "$T" -cf - . >&3
rc=$?
rm -rf "$T"
exit "$rc"
