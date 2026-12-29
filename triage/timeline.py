#!/usr/bin/env python3
"""Oś czasu incydentu (UTC) z jednej paczki triage (X.3).

Użycie:
  triage/timeline.py KATALOG_PACZKI [--ns NS] [--user FRAGMENT ...] [--since ISO] [--until ISO]
                     [--host-path PREFIKS ...] [--all] [--format tsv|md|svg] [-o PLIK]

Źródła w paczce:
  audit    50-telemetry/audit.log.gz i audit-rotated.tar.gz (duplikaty: auditID + stage)
  falco    50-telemetry/falco-<węzeł>.jsonl (linie spoza JSON-a to tekst startowy Falco)
  eventy   40-cluster/events-all.yaml
  host     30-node*/host-recent-files.tsv

Co trafia na oś (domyślnie wpisy dotyczące namespace'u z 00-metadata.txt albo z --ns):
  audit    obiekt w namespace, sam namespace, konto ServiceAccount z tego namespace'u (także gdy działa
           w innym), pytanie o uprawnienia w tym namespace
  falco    k8s.ns.name równe namespace'owi
  eventy   obiekt eventu w namespace
  host     tylko pliki leżące bezpośrednio w / (reszta listy to szum systemowy) oraz --host-path
  --user   zawęża audit log do kont z tym fragmentem w nazwie, ale w całym klastrze; pozostałych źródeł
           nie zmienia, bo nie znają użytkownika API
  --all    wyłącza wybór po namespace, użytkowniku i ścieżce; --since/--until nadal działają
Na stderr zawsze jest bilans: ile wpisów wczytano, wybrano, pominięto (i dlaczego) i ilu nie dało się odczytać.

Czas:
  audit    chwila odebrania żądania. Sesje (exec, watch, log) mają w logu dwa wpisy z tym samym auditID;
           pokazujemy oba: początek i koniec, ten drugi w chwili zakończenia
  eventy   eventTime, a gdy go brak, czas z nazwy eventu (kończy się czasem w ns, szesnastkowo), o ile zgadza
           się z firstTimestamp; w ostateczności firstTimestamp z dokładnością do 1 s
  host     ctime. find podaje czas lokalny węzła, strefę bierzemy z journal-k3s.txt
  Audit log ma zegar serwera, a Falco i pliki hosta zegar swojego węzła, więc kolejność wpisów z różnych maszyn
  odległych o milisekundy zależy od synchronizacji zegarów (tego skrypt nie sprawdza).
  Na osi są też odczyty samego triage (konto administratora tuż po starcie zbierania).

Sekrety: tokeny, hasła i wartości env zastępuje widoczny znacznik [pominięto token, N znaków], a ich liczba
jest na stderr. Wykrywanie działa na wzorcach (JWT, Bearer, token k3s, --password, NAZWA_TOKEN=..., user:hasło@),
więc nietypowy sekret może przejść: przed publikacją przejrzyj wynik. Oryginały zostają w paczce.

Ograniczenia: YAML czyta mały parser zwykłego wyjścia `kubectl get events -o yaml` (stdlib nie ma YAML-a),
a nie dowolny YAML. Kolumna szczegółów to wybór pól, a nie kopia wpisu.
"""
import argparse
import collections
import datetime
import gzip
import io
import json
import os
import re
import sys
import tarfile
import zlib
from urllib.parse import parse_qsl, urlsplit
from xml.sax.saxutils import escape as xml_escape

NS_PER_S = 10 ** 9
SOURCES = ("audit", "falco", "tetragon", "eventy", "host")


class Entry:
    """Jeden wpis osi czasu."""

    def __init__(self, t, source, who, what, common=(), key=(), code=None, coarse=False, t_end=None):
        self.t, self.source, self.who, self.what = t, source, who, what
        self.common = [p for p in common if p]   # IP, klient, token, węzeł...
        self.key = [p for p in key if p]         # to, co ważne w incydencie: polecenie, flagi poda...
        self.code = code                         # "HTTP 201"
        self.coarse = coarse                     # czas z dokładnością do 1 s
        self.t_end = t_end if t_end is not None else t
        self.lane = source
        self.read_only = False
        self.pair = None                         # (auditID, "start"/"end") dla sesji
        self.duration = None
        self.scope = True                        # dotyczy namespace'u
        self.user = None

    def details(self, short=False):
        key = ["szczegóły jak we wpisie początku"] if short and self.key else self.key
        return "; ".join(p for p in [self.code] + self.common + key if p)


class Stats:
    def __init__(self):
        self.read = self.selected = self.bad = self.duplicates = self.text = 0
        self.skipped = collections.Counter()
        self.first = self.last = None
        self.notes = []
        self.present = False     # źródło ma jakiekolwiek dane

    def seen(self, entry):
        self.read += 1
        self.first = entry.t if self.first is None else min(self.first, entry.t)
        self.last = entry.t if self.last is None else max(self.last, entry.t)


# --- Czas -------------------------------------------------------------------------------------------------

TIME_RE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T +](\d\d):(\d\d)(?::(\d\d)(?:[.,](\d+))?)?\s*(Z|[+-]\d\d:?\d\d)?$")


def parse_time(text, offset="Z"):
    """ISO 8601 -> nanosekundy od epoki (int, bo float gubi mikrosekundy). Bez strefy: `offset`."""
    m = TIME_RE.match(str(text).strip())
    if not m:
        raise ValueError("nieczytelny czas: %r" % (text,))
    y, mo, d, h, mi, s, frac, tz = m.groups()
    # Sekunda przestępna (60) nie istnieje w datetime, więc sekundy dodajemy osobno
    base = datetime.datetime(int(y), int(mo), int(d), int(h), int(mi), tzinfo=datetime.timezone.utc)
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    delta = base - epoch
    secs = delta.days * 86400 + delta.seconds + int(s or 0)
    tz = tz or offset
    if tz != "Z":
        digits = tz[1:].replace(":", "")
        shift = int(digits[:2]) * 3600 + int(digits[2:]) * 60
        secs -= shift if tz[0] == "+" else -shift
    return secs * NS_PER_S + int((frac or "0")[:9].ljust(9, "0"))


def fmt_time(t, coarse=False, with_date=True):
    dt = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=t // NS_PER_S)
    out = dt.strftime("%Y-%m-%dT%H:%M:%S" if with_date else "%H:%M:%S")
    if not coarse:
        out += ".%03d" % (t % NS_PER_S // 10 ** 6)
    return out + ("Z" if with_date else "")


def fmt_duration(ns):
    s = ns / NS_PER_S
    if s < 60 and ns % NS_PER_S:
        return ("%.3f s" % s if s < 1 else "%.1f s" % s).replace(".", ",")
    m, s = divmod(int(round(s)), 60)
    h, m = divmod(m, 60)
    return " ".join(p for p in ["%d h" % h if h else "", "%d min" % m if m else "", "%d s" % s if s else ""] if p)


# --- Tekst i sekrety --------------------------------------------------------------------------------------

MARKER_RE = re.compile(r"\[pominięto (?:token|wartość), \d+ znaków\]")
SECRET_NAME = r"[\w.-]*(?:passw(?:or)?d|passphrase|secret|token|api_?key|access_?key|private_?key|credential)[\w.-]*"
SECRET_VALUE = r"[^\s'\"$`\\;|&()\[<>„”]+"
SECRET_RULES = [
    ("token", re.compile(r"()(eyJ[\w-]{8,}(?:\.[\w-]*){0,2})")),                              # JWT
    ("token", re.compile(r"()(K10[0-9a-f]{16,}::[\w-]+:[\w.-]+)")),                           # token węzła k3s
    ("token", re.compile(r"(\bBearer\s+)([\w.~+/=-]{8,})", re.I)),
    ("token", re.compile(r"(\bAuthorization:\s*Basic\s+)([\w+/=-]{4,})", re.I)),
    ("wartość", re.compile(r"((?:^|(?<=[\s'\"„]))--?(?:%s)(?:=|\s+)['\"]?)(%s)" % (SECRET_NAME, SECRET_VALUE), re.I)),
    ("wartość", re.compile(r"(\b(?:%s)=['\"]?)(%s)" % (SECRET_NAME, SECRET_VALUE), re.I)),
    ("wartość", re.compile(r"(\"(?:%s)\\?\"\s*:\s*\\?\")([^\"\\]+)" % SECRET_NAME, re.I)),     # JSON
    ("wartość", re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]*:)([^\s/@'\"$\[]+)(?=@)", re.I)),  # URL user:hasło@
]


def withhold(kind, value):
    return "[pominięto %s, %d znaków]" % (kind, len(value))


def clean(text):
    """Zastępuje sekrety widocznym znacznikiem."""
    text = str(text)
    for kind, rx in SECRET_RULES:
        text = rx.sub(lambda m, k=kind: m.group(1) + withhold(k, m.group(2)), text)
    return text


def one_line(text):
    """Bez znaków sterujących: treść wpisów kontroluje atakujący (kolory terminala, fałszywe wiersze)."""
    text = str(text).strip("\n").replace("\r\n", "\n").replace("\n", "¶").replace("\t", "⇥")
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]",
                  lambda m: "\\u%04x" % ord(m.group()), text)


def show(text):
    return one_line(clean(text))


def show_command(args):
    """Argumenty ze spacjami w „…”: czytelniej niż cytowanie powłoki, gdy w środku jest cały skrypt."""
    parts = [str(a) for a in args]
    return show(" ".join("„%s”" % a.strip("\n") if a == "" or re.search(r"\s", a) else a for a in parts))


# --- Audit log --------------------------------------------------------------------------------------------

SESSION_SUBRESOURCES = ("exec", "attach", "portforward", "log", "proxy")


def dig(obj, *path):
    for p in path:
        obj = obj.get(p) if isinstance(obj, dict) else None
    return obj


def as_dict(obj):
    return obj if isinstance(obj, dict) else {}


def dicts(obj):
    return [x for x in obj if isinstance(x, dict)] if isinstance(obj, list) else []


def pod_spec(obj):
    for path in (("spec", "jobTemplate", "spec", "template", "spec"), ("spec", "template", "spec"), ("spec",)):
        spec = dig(obj, *path)
        if isinstance(spec, dict) and isinstance(spec.get("containers"), list):
            return spec
    return None


def describe_pod(spec):
    """Cechy poda istotne przy ucieczce i kradzieży sekretów."""
    out = ["%s=true" % f for f in ("hostPID", "hostNetwork", "hostIPC") if spec.get(f) is True]
    for v in dicts(spec.get("volumes")):
        if isinstance(v.get("hostPath"), dict):
            out.append("hostPath=%s" % show(v["hostPath"].get("path")))
    if spec.get("serviceAccountName"):
        out.append("SA=%s" % show(spec["serviceAccountName"]))
    for c in dicts(spec.get("initContainers")) + dicts(spec.get("containers")):
        sc = as_dict(c.get("securityContext"))
        bits = ["obraz=%s" % show(c.get("image"))]
        if sc.get("privileged") is True:
            bits.insert(0, "privileged=true")
        if dig(sc, "capabilities", "add"):
            bits.append("capabilities=%s" % show(",".join(map(str, sc["capabilities"]["add"]))))
        if sc.get("runAsUser") is not None:
            bits.append("runAsUser=%s" % show(sc["runAsUser"]))
        command = (c.get("command") or []) + (c.get("args") or [])
        if command:
            bits.append("polecenie=%s" % show_command(command))
        env = []
        for e in dicts(c.get("env")):
            if "value" in e:
                env.append("%s=%s" % (show(e.get("name")), withhold("wartość", str(e["value"]))))
            elif isinstance(e.get("valueFrom"), dict):
                for kind, ref in e["valueFrom"].items():
                    ref = as_dict(ref)
                    target = "/".join(str(ref[k]) for k in ("name", "key", "fieldPath", "resource") if ref.get(k))
                    env.append("%s z %s %s" % (show(e.get("name")), show(kind), show(target)))
            else:
                env.append("%s (pusta)" % show(e.get("name")))
        if env:
            bits.append("env: " + ", ".join(env))
        out.append("kontener %s: %s" % (show(c.get("name")), ", ".join(bits)))
    return out


def describe_object(resource, obj):
    """Szczegóły z treści żądania (dostępne przy poziomie Request / RequestResponse)."""
    if not isinstance(obj, dict):
        return []
    spec = pod_spec(obj)
    if spec:
        return describe_pod(spec)
    if resource in ("rolebindings", "clusterrolebindings") and obj.get("roleRef"):
        who = ", ".join("%s %s" % (s.get("kind"), "/".join(str(s[k]) for k in ("namespace", "name") if s.get(k)))
                        for s in dicts(obj.get("subjects")))
        return ["nadaje %s %s dla: %s" % (show(dig(obj, "roleRef", "kind")), show(dig(obj, "roleRef", "name")), show(who))]
    if resource in ("roles", "clusterroles"):
        rules = ["%s na %s" % (",".join(map(str, r.get("verbs") or [])),
                               ",".join(map(str, r.get("resources") or r.get("nonResourceURLs") or [])))
                 for r in dicts(obj.get("rules"))]
        return ["uprawnienia: " + show("; ".join(rules))] if rules else []
    if resource == "selfsubjectaccessreviews":
        attrs = as_dict(dig(obj, "spec", "resourceAttributes")) or as_dict(dig(obj, "spec", "nonResourceAttributes"))
        if attrs:
            return ["pytanie o: " + show(" ".join("%s=%s" % kv for kv in attrs.items()))]
    if resource == "selfsubjectrulesreviews" and dig(obj, "spec", "namespace"):
        return ["pytanie o uprawnienia w namespace " + show(obj["spec"]["namespace"])]
    return []


def is_component(username):
    return (username.startswith(("system:node:", "system:kube-", "system:serviceaccount:kube-system:"))
            or username in ("system:apiserver", "system:k3s-controller", "system:k3s-supervisor"))


def audit_entry(rec, ns, started, all_stages):
    ref = as_dict(rec.get("objectRef"))
    stage = rec["stage"]
    user = as_dict(rec.get("user"))
    username = str(user.get("username") or "?")
    imp = as_dict(rec.get("impersonatedUser")).get("username")
    who = username + (" jako " + imp if imp else "")
    received = parse_time(rec["requestReceivedTimestamp"])
    staged = parse_time(rec.get("stageTimestamp") or rec["requestReceivedTimestamp"])
    uri = urlsplit(str(rec.get("requestURI") or ""))
    audit_id = rec["auditID"]

    resource, sub = ref.get("resource"), ref.get("subresource")
    if resource:
        what = "%s %s%s" % (rec.get("verb"), resource, "/" + sub if sub else "")
        name = ref.get("name")
        if name:
            what += " " + name
        if ref.get("namespace") and ref["namespace"] != ns:
            what += " (ns %s)" % ref["namespace"]
    else:
        what = "%s %s" % (rec.get("verb"), uri.path)

    status = as_dict(rec.get("responseStatus"))
    code = status.get("code")
    notes = as_dict(rec.get("annotations"))
    denied = notes.get("authorization.k8s.io/decision") == "forbid"
    code_text = None
    if code is not None or denied:
        code_text = "HTTP %s%s" % (code if code is not None else "?", " (odmowa RBAC)" if denied else "")

    key = []
    if sub in ("exec", "attach", "portforward"):
        query = parse_qsl(uri.query, keep_blank_values=True)
        container = [v for k, v in query if k == "container"]
        command = [v for k, v in query if k == "command"]
        ports = [v for k, v in query if k == "ports"]
        if command:
            key.append("polecenie: " + show_command(command))
        if container:
            key.append("kontener=" + show(container[0]))
        if ports:
            key.append("porty=" + show(",".join(ports)))
    if rec.get("verb") in ("create", "update", "patch") or str(resource).startswith("selfsubject"):
        # Przy patch treść żądania to sama łatka, pełny obiekt jest dopiero w odpowiedzi
        for body in ("requestObject", "responseObject"):
            described = describe_object(resource, rec.get(body)) if not sub else []
            if described:
                key += described
                break

    extra = as_dict(user.get("extra"))

    def ext(name):
        value = extra.get("authentication.kubernetes.io/" + name)
        return str(value[0]) if isinstance(value, list) and value else None

    if ext("pod-name"):
        node = ext("node-name")
        key.append("żądanie z poda %s%s" % (show(ext("pod-name")), " (węzeł %s)" % show(node) if node else ""))
    common = ["IP " + show(", ".join(map(str, rec["sourceIPs"])))] if isinstance(rec.get("sourceIPs"), list) else []
    agent = str(rec.get("userAgent") or "")
    if agent:
        common.append("klient " + show(agent.split(" ")[0]))
    issued = str(notes.get("authentication.kubernetes.io/issued-credential-id") or "")
    if issued:
        key.append("wydano token " + show(issued)[:12] + "…")   # JTI = identyfikator tokenu, nie token
    if (ext("credential-id") or "").startswith("JTI="):
        common.append("token " + show(ext("credential-id"))[:12] + "…")
    if (code or 0) >= 400 and status.get("message"):
        key.append("komunikat: " + show(status["message"]))

    t, pair, duration = received, None, None
    if stage == "ResponseComplete" and audit_id in started:
        t, pair, duration = staged, (audit_id, "end"), staged - received
        what += " (koniec sesji)"
    elif stage == "ResponseStarted":
        # Koniec może być poza logiem (sesja trwa albo wpis zginął w rotacji)
        open_end = "ResponseComplete" not in all_stages[audit_id]
        what += " (początek sesji%s)" % (", końca brak w logu" if open_end else "")
        pair = (audit_id, "start")
    elif stage == "ResponseComplete":
        duration = staged - received
        if duration < NS_PER_S:
            duration = None
    else:
        what += " (etap %s)" % stage
    if duration is not None:
        common.append("trwało %s" % fmt_duration(duration))
    if pair:
        common.append("auditID=%s" % str(audit_id)[:8])

    e = Entry(t, "audit", show(who), show(what), common, key, code_text)
    e.pair, e.duration, e.user = pair, duration, who
    e.read_only = (rec.get("verb") in ("get", "list", "watch") and (code or 0) < 400
                   and resource not in (None, "secrets") and sub not in ("exec", "attach", "portforward", "proxy"))
    own_prefix = "system:serviceaccount:%s:" % ns
    request_spec = as_dict(dig(rec, "requestObject", "spec"))
    asked = request_spec.get("namespace") if str(resource).startswith("selfsubject") else None
    asked = asked or dig(request_spec, "resourceAttributes", "namespace")
    e.scope = (ref.get("namespace") == ns or (resource == "namespaces" and ref.get("name") == ns)
               or username.startswith(own_prefix) or str(imp or "").startswith(own_prefix) or asked == ns)
    if username.startswith("system:serviceaccount:") and not is_component(username):
        e.lane = "sa"
    else:
        e.lane = "komponenty" if is_component(username) else "uzytkownicy"
    return e


def read_lines(stream, stats, label):
    """Wiersze ze strumienia; ucięty albo uszkodzony gzip oddaje to, co dało się odczytać."""
    tail = b""
    try:
        while True:
            chunk = stream.read(1 << 16)
            if not chunk:
                break
            lines = (tail + chunk).split(b"\n")
            tail = lines.pop()
            yield from lines
    except (EOFError, OSError, zlib.error) as err:
        stats.notes.append("%s: plik uszkodzony lub ucięty (%s), wczytano początek" % (label, err))
    if tail:
        yield tail


def audit_streams(package, stats):
    """(etykieta, strumień) dla bieżącego i zrotowanych audit logów."""
    rotated = os.path.join(package, "50-telemetry", "audit-rotated.tar.gz")
    if os.path.isfile(rotated) and os.path.getsize(rotated) > 0:
        try:
            with tarfile.open(rotated, "r:gz") as tar:
                for member in tar:
                    if member.isfile():
                        # Rotowane pliki mogą być dodatkowo spakowane (audit-log-compress)
                        f = tar.extractfile(member)
                        yield member.name, gzip.GzipFile(fileobj=f) if member.name.endswith(".gz") else f
        except (tarfile.TarError, EOFError, OSError, zlib.error) as err:
            stats.notes.append("audit-rotated.tar.gz: archiwum uszkodzone (%s)" % err)
    current = os.path.join(package, "50-telemetry", "audit.log.gz")
    if not os.path.isfile(current):
        stats.notes.append("brak pliku audit.log.gz")
    elif os.path.getsize(current) == 0:
        stats.notes.append("audit.log.gz jest pusty: audit log wyłączony (faza A) albo krok triage się nie udał")
    else:
        with open(current, "rb") as f:
            yield "audit.log.gz", gzip.GzipFile(fileobj=f)


def load_audit(package, ns, stats):
    records, stages = {}, collections.defaultdict(set)
    for label, stream in audit_streams(package, stats):
        for raw in read_lines(stream, stats, label):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw.decode("utf-8", "replace"))
                ident = (rec["auditID"], rec["stage"])
                parse_time(rec["requestReceivedTimestamp"])
            except (ValueError, KeyError, TypeError):
                stats.bad += 1
                continue
            if ident in records:
                stats.duplicates += 1
                continue
            records[ident] = rec
            stages[ident[0]].add(ident[1])
    started = {i for i, s in stages.items() if "ResponseStarted" in s}
    for rec in records.values():
        try:
            entry = audit_entry(rec, ns, started, stages)
        except (ValueError, KeyError, TypeError, AttributeError):
            stats.bad += 1
            continue
        yield entry


# --- Falco ------------------------------------------------------------------------------------------------

def load_falco(package, ns, stats):
    folder = os.path.join(package, "50-telemetry")
    files = sorted(f for f in (os.listdir(folder) if os.path.isdir(folder) else [])
                   if f.startswith("falco-") and f.endswith(".jsonl"))
    if not files:
        stats.notes.append("brak plików falco-<węzeł>.jsonl")
    for name in files:
        node = name[len("falco-"):-len(".jsonl")]
        with open(os.path.join(folder, name), encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                if not line.strip():
                    continue
                if not line.startswith("{"):
                    stats.text += 1
                    continue
                try:
                    rec = json.loads(line)
                    t = parse_time(rec["time"])
                    fields = as_dict(rec.get("output_fields"))
                    rule = str(rec["rule"])
                except (ValueError, KeyError, TypeError, AttributeError):
                    stats.bad += 1
                    continue

                def val(key, fields=fields):
                    v = fields.get(key)
                    return None if v in (None, "", "<NA>") else v

                cmd = val("proc.cmdline")
                proc = val("proc.name") or (str(cmd).split() or ["?"])[0] if cmd or val("proc.name") else "?"
                attack = [x for x in rec.get("tags") or [] if re.match(r"^T\d{4}", str(x))]
                key = ["proces: " + show(cmd) if cmd else show(rec.get("output") or "")]
                if val("fd.name"):
                    key.append("plik/połączenie: " + show(val("fd.name")))
                common = [
                    "[%s]" % show(rec.get("priority")),
                    "pod=%s" % show(val("k8s.pod.name")) if val("k8s.pod.name") else "bez poda (proces hosta?)",
                    "kontener=%s" % show(val("container.name")) if val("container.name") else None,
                    "proces nadrzędny=%s" % show(val("proc.pname")) if val("proc.pname") else None,
                    "węzeł=" + node,
                    "ATT&CK " + show(",".join(attack)) if attack else None,
                ]
                if val("k8s.ns.name") and val("k8s.ns.name") != ns:
                    common.append("ns=" + show(val("k8s.ns.name")))
                e = Entry(t, "falco", show("%s / %s" % (val("user.name") or "?", proc)), show(rule), common, key)
                e.scope = val("k8s.ns.name") == ns
                yield e


# --- Tetragon ---------------------------------------------------------------------------------------------
# Plik tetragon-<węzeł>.jsonl.gz zbiera triage: zdarzenia procesów z namespace'u celu i wszystkie trafienia
# polityk (process_kprobe). Start procesu (process_exec) daje wiersz, koniec (process_exit) liczymy jako pominięty.

def tetragon_args(args):
    """Argumenty funkcji jądra z polityki: ścieżka pliku, połączenie, liczby."""
    out = []
    for a in args or []:
        a = as_dict(a)
        if "file_arg" in a or "linux_binprm_arg" in a:
            out.append(str(as_dict(a.get("file_arg") or a.get("linux_binprm_arg")).get("path")))
        elif "sock_arg" in a:
            s = as_dict(a["sock_arg"])
            out.append("%s:%s -> %s:%s" % (s.get("saddr"), s.get("sport"), s.get("daddr"), s.get("dport")))
        elif "int_arg" in a:
            out.append(str(a["int_arg"]))
        elif a:
            out.append(json.dumps(a, ensure_ascii=False))
    return ", ".join(out)


def tetragon_files(folder):
    names = sorted(f for f in (os.listdir(folder) if os.path.isdir(folder) else [])
                   if f.startswith("tetragon-") and (f.endswith(".jsonl") or f.endswith(".jsonl.gz")))
    for name in names:
        node = re.sub(r"\.jsonl(\.gz)?$", "", name[len("tetragon-"):])
        path = os.path.join(folder, name)
        if os.path.getsize(path) == 0:
            continue
        with open(path, "rb") as f:
            yield name, node, gzip.GzipFile(fileobj=f) if name.endswith(".gz") else f


def load_tetragon(package, ns, stats):
    folder = os.path.join(package, "50-telemetry")
    found = False
    for label, node, stream in tetragon_files(folder):
        found = True
        for raw in read_lines(stream, stats, label):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw.decode("utf-8", "replace"))
                kind = next(k for k in rec if k.startswith("process_"))
                ev = as_dict(rec[kind])
                proc = as_dict(ev.get("process"))
                t = parse_time(rec["time"])
            except (ValueError, KeyError, TypeError, StopIteration):
                stats.bad += 1
                continue
            pod = as_dict(proc.get("pod"))
            binary = str(proc.get("binary") or "?")
            cmd = " ".join(p for p in (binary, str(proc.get("arguments") or "")) if p)
            host_mnt = dig(proc, "ns", "mnt", "is_host") is True
            parent = os.path.basename(str(dig(ev, "parent", "binary") or ""))
            common = [
                "pod=%s" % show(pod.get("name")) if pod.get("name") else "bez poda (proces hosta)",
                "kontener=%s" % show(dig(pod, "container", "name")) if dig(pod, "container", "name") else None,
                "w przestrzeni mnt hosta" if host_mnt and pod.get("name") else None,
                "proces nadrzędny=%s" % show(parent) if parent else None,
                "węzeł=" + node,
            ]
            if pod.get("namespace") and pod.get("namespace") != ns:
                common.append("ns=" + show(pod.get("namespace")))
            if kind == "process_kprobe":
                tags = [x for x in ev.get("tags") or [] if re.match(r"^T\d{4}", str(x))]
                common.append("ATT&CK " + show(",".join(tags)) if tags else None)
                what = ev.get("message") or ev.get("policy_name") or ev.get("function_name") or kind
                key = ["proces: " + show(cmd), "%s(%s)" % (show(ev.get("function_name")),
                                                           show(tetragon_args(ev.get("args"))))]
            elif kind == "process_exec":
                what = "uruchomienie " + os.path.basename(binary)
                key = ["proces: " + show(cmd)]
            else:
                stats.read += 1
                stats.skipped["koniec procesu (%s)" % kind] += 1
                continue
            e = Entry(t, "tetragon", show("uid %s / %s" % (proc.get("uid", "?"), os.path.basename(binary))),
                      show(what), common, key)
            e.scope = pod.get("namespace") == ns
            yield e
    if not found:
        stats.notes.append("brak plików tetragon-<węzeł>.jsonl.gz (Tetragon nie działał albo faza A)")


# --- Eventy (YAML) ----------------------------------------------------------------------------------------

YAML_KEY = re.compile(r"^( *)([A-Za-z_][\w./-]*):(?: (.*))?$")
YAML_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r",
                "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0",
                "L": "\u2028", "P": "\u2029"}


def fold(lines):
    """Zwijanie wierszy YAML: jeden podział = spacja, k pustych wierszy = k znaków nowej linii."""
    out, blanks = lines[0].rstrip(), 0
    for line in lines[1:]:
        if not line.strip():
            blanks += 1
            continue
        out += "\n" * blanks if blanks else " "
        out += line.strip()
        blanks = 0
    return out


def yaml_scalar(first, rest):
    """Skalar z wierszy `rest` (kontynuacja, głębsze wcięcie) w stylu, jaki emituje kubectl."""
    if first[:1] in "|>" and first[:1]:
        body = [x for x in rest]
        widths = [len(x) - len(x.lstrip(" ")) for x in body if x.strip()]
        indent = min(widths) if widths else 0
        body = [x[indent:] for x in body]
        while body and not body[-1].strip():
            body.pop()
        return "\n".join(body) if first[0] == "|" else fold(body or [""])
    if first.startswith('"'):
        text = first
        for line in rest:
            escaped = len(text) - len(text.rstrip("\\"))
            if escaped % 2:                              # "\" na końcu wiersza: podział bez spacji
                text = text[:-1] + line.strip()
            else:
                text = text.rstrip() + ("\n" if not line.strip() else "" if text.endswith("\n") else " ") + line.strip()
        body = text[1:-1] if text.endswith('"') and len(text) > 1 else text[1:]
        return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)",
                      lambda m: YAML_ESCAPES.get(m.group(1), m.group(1)) if len(m.group(1)) == 1
                      else chr(int(m.group(1)[1:], 16)), body)
    text = fold([first] + rest)
    if text.startswith("'"):
        return text[1:-1].replace("''", "'") if text.endswith("'") and len(text) > 1 else text[1:]
    return None if text in ("null", "~", "") else {"{}": {}, "[]": []}.get(text, text)


def yaml_mapping(lines):
    """Zagnieżdżone mapy i skalary (jako tekst). Listy pomija, bo w evencie nie są nam potrzebne."""
    out, i = {}, 0
    base = len(lines[0]) - len(lines[0].lstrip(" ")) if lines else 0
    while i < len(lines):
        m = YAML_KEY.match(lines[i])
        i += 1
        if not m or len(m.group(1)) != base:
            continue
        rest = []
        while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip(" ")) > base):
            rest.append(lines[i])
            i += 1
        value = m.group(3)
        if value is None or value == "":
            out[m.group(2)] = yaml_mapping(rest) if rest else None
        else:
            out[m.group(2)] = yaml_scalar(value, rest)
    return out


def yaml_items(text):
    """Elementy listy `items:` z `kubectl get ... -o yaml` (lista bez wcięcia)."""
    item, inside = None, False
    for line in text.split("\n"):
        if line.startswith("- ") and inside:
            if item:
                yield yaml_mapping(item)
            item = ["  " + line[2:]]
        elif line and not line.startswith(" "):
            if item:
                yield yaml_mapping(item)
            item, inside = None, line.startswith("items:")
        elif item is not None:
            item.append(line)
    if item:
        yield yaml_mapping(item)


def event_time(ev):
    """(czas, dokładność 1 s?)"""
    if ev.get("eventTime"):
        return parse_time(ev["eventTime"]), False
    meta = as_dict(ev.get("metadata"))
    t = parse_time(ev.get("firstTimestamp") or ev.get("lastTimestamp") or meta["creationTimestamp"])
    # client-go nazywa eventy <obiekt>.<UnixNano szesnastkowo>, a firstTimestamp ucina do sekund
    suffix = str(meta.get("name") or "").rsplit(".", 1)[-1]
    if re.match(r"^[0-9a-f]{15,16}$", suffix) and int(suffix, 16) // NS_PER_S == t // NS_PER_S:
        return int(suffix, 16), False
    return t, True


def load_events(package, ns, stats):
    path = os.path.join(package, "40-cluster", "events-all.yaml")
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        stats.notes.append("brak pliku events-all.yaml albo jest pusty")
        return
    with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
        text = f.read()
    for ev in yaml_items(text):
        try:
            t, coarse = event_time(ev)
            obj = as_dict(ev.get("involvedObject"))
            series = as_dict(ev.get("series"))
            last = series.get("lastObservedTime") or ev.get("lastTimestamp")
            count = int(series.get("count") or ev.get("count") or 1)
            t_end = max(t, parse_time(last)) if last else t
            reason = str(ev["reason"])
        except (ValueError, KeyError, TypeError):
            stats.bad += 1
            continue
        src = as_dict(ev.get("source"))
        who = ev.get("reportingComponent") or src.get("component") or "?"
        host = src.get("host") or ev.get("reportingInstance")
        kind = str(obj.get("kind") or "?").lower()
        what = "%s %s/%s" % (reason, kind, obj.get("name") or "?")
        if obj.get("namespace") and obj["namespace"] != ns:
            what += " (ns %s)" % obj["namespace"]
        common = ["[%s]" % show(ev["type"]) if ev.get("type") not in (None, "Normal") else None,
                  "z: " + show(host) if host else None,
                  "×%d, ostatnio %s" % (count, fmt_time(t_end, True)) if count > 1 else None,
                  "czas z dokładnością do 1 s" if coarse else None]
        e = Entry(t, "eventy", show(who), show(what), common, [show(ev.get("message") or "")], None, coarse, t_end)
        e.scope = obj.get("namespace") == ns or (kind == "namespace" and obj.get("name") == ns)
        yield e


# --- Pliki hosta ------------------------------------------------------------------------------------------

def node_names(package):
    """Katalog 30-node* -> nazwa węzła; dla 30-node/ nazwa jest tylko w collection.log."""
    names = {}
    path = os.path.join(package, "collection.log")
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.search(r"\t(30-node[^/\t]*)/\twęzeł (\S+)", line)
                if m:
                    names[m.group(1)] = m.group(2)
    return names


def node_offset(folder):
    path = os.path.join(folder, "journal-k3s.txt")
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+([+-]\d\d:?\d\d|Z)", line)
                if m:
                    return m.group(1)
    return None


def load_host(package, prefixes, stats):
    names = node_names(package)
    folders = sorted(d for d in os.listdir(package) if d.startswith("30-node") and os.path.isdir(os.path.join(package, d)))
    found = False
    for d in folders:
        path = os.path.join(package, d, "host-recent-files.tsv")
        if not os.path.isfile(path):
            continue
        found = True
        node = names.get(d) or d[len("30-node-"):] or "?"
        offset = node_offset(os.path.join(package, d))
        if offset is None:
            stats.notes.append("%s: nieznana strefa czasowa węzła, przyjęto UTC" % node)
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line or line.startswith("CTIME\t"):
                    continue
                cols = line.split("\t", 5)
                try:
                    ctime, mtime, owner, mode, size, name = cols
                    t, tm = parse_time(ctime, offset or "Z"), parse_time(mtime, offset or "Z")
                except ValueError:
                    stats.bad += 1
                    continue
                common = ["węzeł=" + node, "tryb=%s, %s B" % (show(mode), show(size)),
                          "lista plików nie mówi, który pod go zmienił"]
                key = []
                if abs(t - tm) >= NS_PER_S:
                    key.append("mtime inny niż ctime: %s (podrobiony, zachowany przy kopiowaniu albo zmiana samych atrybutów)"
                               % fmt_time(tm))
                e = Entry(t, "host", show(owner), "plik hosta zmieniony: " + show(name), common, key)
                e.scope = name.count("/") == 1 or any(name.startswith(p) for p in prefixes)
                yield e
    if not found:
        stats.notes.append("brak plików host-recent-files.tsv")


# --- Wybór i wynik ----------------------------------------------------------------------------------------

def read_metadata(package):
    path = os.path.join(package, "00-metadata.txt")
    if not os.path.isfile(path):
        return None, None, None
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    target = re.search(r"^cel:\s+pod ([^/\s]+)/(\S+)", text, re.M)
    phase = re.search(r"^faza labu:\s+(\S+)", text, re.M)
    return (target.group(1), target.group(2), phase and phase.group(1)) if target else (None, None, phase and phase.group(1))


def select(entries, stats, args, since, until):
    chosen = []
    for e in entries:
        s = stats[e.source]
        s.seen(e)
        if not args.all:
            if args.user and e.source == "audit":
                if not any(u in e.user for u in args.user):
                    s.skipped["inny użytkownik"] += 1
                    continue
            elif not e.scope:
                s.skipped["poza wybraną ścieżką" if e.source == "host" else "poza namespace"] += 1
                continue
        # Powtarzany event trwa od pierwszego do ostatniego wystąpienia
        if (since is not None and e.t_end < since) or (until is not None and e.t > until):
            s.skipped["poza zakresem czasu"] += 1
            continue
        s.selected += 1
        chosen.append(e)
    chosen.sort(key=lambda e: (e.t, SOURCES.index(e.source)))
    return chosen


def rows_of(entries):
    starts = {e.pair[0] for e in entries if e.pair and e.pair[1] == "start"}
    for e in entries:
        short = bool(e.pair and e.pair[1] == "end" and e.pair[0] in starts)
        yield fmt_time(e.t, e.coarse), e.source, e.who, e.what, e.details(short)


HEADER = ("czas_utc", "źródło", "kto", "co", "szczegóły")


def render_tsv(entries, _ctx):
    return "\n".join("\t".join(r) for r in [HEADER] + list(rows_of(entries))) + "\n"


def render_md(entries, ctx):
    def esc(text):
        return re.sub(r"([\\`*_\[\]|<>])", r"\\\1", text)
    head = "**%s**\n\n" % esc(ctx["title"])
    table = ["| Czas (UTC) | Źródło | Kto | Co | Szczegóły |", "|---|---|---|---|---|"]
    table += ["| %s |" % " | ".join(esc(c) for c in r) for r in rows_of(entries)]
    return head + "\n".join(table) + "\n"


# --- SVG --------------------------------------------------------------------------------------------------
# Tory są pionowe, czas biegnie w dół, każdy wiersz ma swój opis z prawej. Oś nie jest liniowa: incydent to
# sekundy aktywności i minuty ciszy, a na osi liniowej podpisy nachodziłyby na siebie. Przerwy są opisane.

LANES = [  # klucz, nagłówek, kolor (stały dla toru, niezależnie od tego, które tory są na rysunku)
    ("sa", ("Service", "account"), "#257de0"),
    ("uzytkownicy", ("Inni", "użytkownicy"), "#f47230"),
    ("komponenty", ("Komponenty", "klastra"), "#00b894"),
    ("eventy", ("Eventy", "K8s"), "#f2a600"),
    ("falco", ("Falco", "(runtime)"), "#ee7fac"),
    ("tetragon", ("Tetragon", "(runtime)"), "#7b61ff"),
    ("host", ("Pliki", "hosta"), "#008a17"),
]
FONT = "Helvetica, Arial, 'Liberation Sans', sans-serif"
INK, INK2, GRID = "#191919", "#5c5c5c", "#dcdcdc"
SVG_WIDTH, LANE_W, TIME_W, MARGIN = 1000, 74, 96, 24
FOLD_NS, GAP_NS = 2 * NS_PER_S, 10 * NS_PER_S
NARROW, WIDE = set("iljtfrI.,:;'|!()[]/ -"), set("mwMW@%—×…⇥")


def text_width(text, size, bold=False):
    """Szerokość w Helvetice/Arialu z niewielkim zapasem (bez mierzenia fontu)."""
    units = sum(0.34 if c in NARROW else 0.95 if c in WIDE else 0.70 if c.isupper() else 0.56 for c in text)
    return units * size * (1.06 if bold else 1.0)


def wrap(text, size, width, max_lines, bold=False):
    """(wiersze, czy skrócono). Bardzo długie słowa są łamane."""
    lines, line, words = [], "", text.split(" ")
    while words:
        word = words.pop(0)
        trial = line + " " + word if line else word
        if text_width(trial, size, bold) <= width:
            line = trial
        elif line:
            lines.append(line)
            line = ""
            words.insert(0, word)
        else:
            cut = max(1, len(word) - 1)
            while cut > 1 and text_width(word[:cut], size, bold) > width:
                cut -= 1
            lines.append(word[:cut])
            words.insert(0, word[cut:])
        if len(lines) == max_lines and (words or line):
            last = lines[-1]
            while last and text_width(last + "…", size, bold) > width:
                last = last[:-1]
            lines[-1] = last.rstrip() + "…"
            return lines, True
    if line:
        lines.append(line)
    return lines, False


def svg_groups(entries):
    """Zwija wpisy oddalone o najwyżej 2 s: powtórzenia, odczyty jednego konta, pracę komponentów klastra.

    Para początek/koniec sesji to jeden wiersz. Wiersz stoi w chwili pierwszego wpisu, a jego koniec jest w tytule.
    """
    groups, last, sessions = [], {}, {}
    for e in entries:
        if e.pair and e.pair[1] == "end" and e.pair[0] in sessions:
            g = sessions[e.pair[0]]
            g["entries"].append(e)
            g["duration"] = e.duration
            continue
        # 404 przy odczycie to sprawdzenie, czy obiekt istnieje; 403 zostaje osobno, bo to sygnał
        if e.lane == "komponenty":
            key = (e.lane,)
        elif e.source == "audit" and (e.read_only or (e.code == "HTTP 404" and e.what.startswith("get "))):
            key = (e.lane, e.who, "odczyty")
        else:
            key = (e.lane, e.who, e.what, e.code)
        g = last.get(key)
        if g and e.t - g["last"] <= FOLD_NS and not (e.pair and len(key) > 3):
            g["entries"].append(e)
            g["last"] = e.t
            g["n"] += 1
        else:
            g = {"key": key, "entries": [e], "last": e.t, "n": 1, "duration": None}
            groups.append(g)
            last[key] = g
        if e.pair:
            sessions[e.pair[0]] = g
    return groups


def short_who(who):
    return re.sub(r"\bsystem:serviceaccount:", "SA ", who)


def group_text(g):
    first = g["entries"][0]
    mixed = len(g["key"]) < 4 and g["n"] > 1
    if mixed:
        kinds = collections.OrderedDict()
        for e in g["entries"]:
            if e.pair and e.pair[1] == "end" and "początek" in "".join(x.what for x in g["entries"] if x.pair and x.pair[0] == e.pair[0]):
                continue                        # koniec sesji już policzonej
            name = re.sub(r" \((?:początek|koniec) sesji[^)]*\)", "", e.what)
            if e.code and e.code[5:6] not in ("1", "2"):
                name += " (%s)" % e.code.replace("HTTP ", "")
            if first.lane == "komponenty":
                name = "%s: %s" % (short_who(e.who), name)
            kinds[name] = kinds.get(name, 0) + 1
        title = "praca komponentów" if first.lane == "komponenty" else "odczyty"
        parts = ["%s%s" % (k, " ×%d" % n if n > 1 else "") for k, n in kinds.items()]
        detail = ", ".join(parts)
        if first.lane != "komponenty":
            detail = short_who(first.who) + ": " + detail
    else:
        title = re.sub(r" \(początek sesji\)", "", first.what)
        if g["duration"] is not None:
            title += " (sesja %s)" % fmt_duration(g["duration"])
        head = [p for p in first.common if p.startswith("[")]
        if first.source == "audit":
            head = [short_who(first.who) + (", " + first.code if first.code else "")]
        tail = [p for p in first.common if p.startswith("węzeł=")]
        if g["n"] > 1 and any(e.key != first.key for e in g["entries"]):
            head.append("szczegóły pierwszego z %d" % g["n"])
        detail = "; ".join(head + [k for k in first.key if not k.startswith("komunikat: ")] + tail)
    if g["n"] > 1:
        end = fmt_time(g["last"], with_date=False)
        title += " ×%d" % g["n"] + (" (do\u00a0%s)" % end if end != fmt_time(first.t, with_date=False) else "")
    return title, detail.replace("HTTP ", "HTTP\u00a0")


def render_svg(entries, ctx):
    used = [lane for lane in LANES if any(e.lane == lane[0] for e in entries)]
    lane_x = {key: MARGIN + TIME_W + LANE_W * i + LANE_W / 2 for i, (key, _, _) in enumerate(used)}
    color = {key: c for key, _, c in LANES}
    text_x = MARGIN + TIME_W + LANE_W * len(used) + 14
    text_w = SVG_WIDTH - MARGIN - text_x
    groups = svg_groups(entries)
    body, shortened = [], 0

    def text(x, y, content, size=12, fill=INK, weight=None, anchor=None):
        body.append('<text x="%.1f" y="%.1f" font-size="%s" fill="%s"%s%s>%s</text>' % (
            x, y, size, fill, ' font-weight="%s"' % weight if weight else "",
            ' text-anchor="%s"' % anchor if anchor else "", xml_escape(content)))

    y = MARGIN + 14
    for line in wrap(ctx["title"], 17, SVG_WIDTH - 2 * MARGIN, 3, True)[0]:
        text(MARGIN, y, line, 17, INK, "bold")
        y += 21
    day = fmt_time(entries[0].t)[:10] if entries else ""
    folded = len(entries) != len(groups)
    sub = "%sCzas UTC, oś nieliniowa (przerwy opisane). Wpisów: %d%s." % (
        day + ". " if day else "", len(entries),
        ", wierszy: %d; ×N = N wpisów zwiniętych w wiersz, SA = service account"
        % len(groups) if folded else "")
    for line in wrap(sub, 12, SVG_WIDTH - 2 * MARGIN, 3)[0]:
        text(MARGIN, y, line, 12, INK2)
        y += 16
    for line in wrap(ctx["missing"], 12, SVG_WIDTH - 2 * MARGIN, 4, True)[0] if ctx["missing"] else []:
        text(MARGIN, y, line, 12, INK, "bold")
        y += 16

    y += 22
    text(MARGIN, y + 14, "Czas", 11, INK2)
    for key, header, _ in used:
        text(lane_x[key], y, header[0], 11, INK, "bold", "middle")
        text(lane_x[key], y + 14, header[1], 11, INK, "bold", "middle")
    text(text_x, y + 14, "Co się stało", 11, INK2)
    y += 24
    top = y
    marks, prev = [], None
    for g in groups:
        first = g["entries"][0]
        if prev is not None and first.t - prev >= GAP_NS:
            marks.append('<rect x="%d" y="%.1f" width="%d" height="20" fill="#f3f3f3"/>'
                         % (MARGIN, y + 4, SVG_WIDTH - 2 * MARGIN))
            text(SVG_WIDTH / 2, y + 18, "przerwa %s" % fmt_duration((first.t - prev) // NS_PER_S * NS_PER_S),
                 11, INK2, None, "middle")
            y += 28
        elif prev is not None and fmt_time(first.t)[:10] != fmt_time(prev)[:10]:
            text(MARGIN, y + 14, fmt_time(first.t)[:10], 11, INK2)
            y += 20
        prev = max(prev or 0, max(e.t for e in g["entries"]))
        title, detail = group_text(g)
        t_lines, t_cut = wrap(title, 13, text_w, 2, True)
        d_lines, d_cut = wrap(detail, 11.5, text_w, 3)
        shortened += t_cut or d_cut
        row_h = 9 + 16 * len(t_lines) + 14.5 * len(d_lines) + 5
        # Pełna treść (bez skrótów) w dymku i dla czytników ekranu
        tooltip = "\n".join(" | ".join(r) for r in rows_of(g["entries"]))
        body.append("<g><title>%s</title>" % xml_escape(tooltip))
        body.append('<rect x="%d" y="%.1f" width="%d" height="%.1f" fill="#ffffff" fill-opacity="0"/>'
                    % (MARGIN, y, SVG_WIDTH - 2 * MARGIN, row_h))
        ty = y + 9 + 12
        text(MARGIN, ty - 1, fmt_time(first.t, first.coarse, False), 12, INK)
        cx, cy = lane_x[first.lane], ty - 5
        body.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="1"/>'
                    % (cx + 9, cy, text_x - 6, cy, GRID))
        body.append('<circle cx="%.1f" cy="%.1f" r="6" fill="%s" stroke="#ffffff" stroke-width="2"/>'
                    % (cx, cy, color[first.lane]))
        for line in t_lines:
            text(text_x, ty, line, 13, INK, "bold")
            ty += 16
        for line in d_lines:
            text(text_x, ty - 1, line, 11.5, INK2)
            ty += 14.5
        body.append("</g>")
        y += row_h
    if not entries:
        text(MARGIN, y + 20, "Brak wpisów spełniających kryteria wyboru.", 13)
        y += 32
    bottom = y + 6
    lanes = ['<line x1="%.1f" y1="%d" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="1"/>'
             % (lane_x[k], top, lane_x[k], bottom, GRID) for k, _, _ in used]
    ctx["shortened"] = shortened
    height = int(bottom + MARGIN)
    return "\n".join(
        ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" font-family="%s" '
         'role="img" xml:lang="pl">' % (SVG_WIDTH, height, SVG_WIDTH, height, FONT),
         "<title>%s</title>" % xml_escape(ctx["title"]),
         '<rect width="100%" height="100%" fill="#ffffff"/>'] + lanes + marks + body + ["</svg>"]) + "\n"


# --- Bilans i main ----------------------------------------------------------------------------------------

def print_balance(stats, err):
    for name in SOURCES:
        s = stats[name]
        omitted = sum(s.skipped.values())
        why = ", ".join("%s: %d" % kv for kv in sorted(s.skipped.items()))
        line = "%-7s wczytano %d, wybrano %d, pominięto %d%s, nieczytelne %d" % (
            name + ":", s.read, s.selected, omitted, " (%s)" % why if why else "", s.bad)
        if s.duplicates:
            line += ", duplikaty %d" % s.duplicates
        if s.text:
            line += ", linie tekstu startowego (nie JSON) %d" % s.text
        if s.first is not None:
            line += "; dane od %s do %s" % (fmt_time(s.first), fmt_time(s.last))
        print(line, file=err)
        for note in s.notes:
            print("        UWAGA: " + note, file=err)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Użycie: %s\nBŁĄD: %s\n" % (self.usage, message))


def main(argv=None):
    p = Parser(prog="timeline.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
               usage="timeline.py KATALOG_PACZKI [--ns NS] [--user FRAGMENT ...] [--since ISO] [--until ISO] "
                     "[--host-path PREFIKS ...] [--all] [--format tsv|md|svg] [-o PLIK]")
    p.add_argument("package")
    p.add_argument("--ns")
    p.add_argument("--user", nargs="+", action="extend", default=[])
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--host-path", nargs="+", action="extend", default=[])
    p.add_argument("--all", action="store_true")
    p.add_argument("--format", choices=("tsv", "md", "svg"), default="tsv")
    p.add_argument("-o", "--output")
    args = p.parse_args(argv)

    package = os.path.realpath(args.package)
    if not os.path.isdir(package):
        p.error("to nie jest katalog paczki: %s (archiwum .tar.gz najpierw rozpakuj)" % args.package)
    meta_ns, pod, phase = read_metadata(package)
    ns = args.ns or meta_ns
    if not ns and not args.all:
        p.error("brak namespace'u w 00-metadata.txt, podaj --ns albo --all")
    try:
        since = parse_time(args.since) if args.since else None
        until = parse_time(args.until) if args.until else None
    except ValueError as e:
        p.error("%s; oczekiwany format: 2026-01-31T12:00:00Z (bez strefy = UTC)" % e)
    if args.output:
        target = os.path.realpath(args.output)
        # Paczka to dowód z policzonymi sumami SHA-256
        if target.startswith(package + os.sep):
            p.error("wynik nie może trafić do paczki dowodów: %s" % args.output)

    stats = {s: Stats() for s in SOURCES}
    entries = []
    for source, loader in (("audit", load_audit(package, ns, stats["audit"])),
                           ("falco", load_falco(package, ns, stats["falco"])),
                           ("tetragon", load_tetragon(package, ns, stats["tetragon"])),
                           ("eventy", load_events(package, ns, stats["eventy"])),
                           ("host", load_host(package, args.host_path, stats["host"]))):
        entries += loader
    chosen = select(entries, stats, args, since, until)

    scope = "cały klaster" if args.all else "namespace %s" % ns
    if pod and (args.all or ns == meta_ns):
        scope += ", pod %s" % pod
    title = "Oś czasu incydentu: " + scope
    if args.user and not args.all:
        title += "; audit log tylko dla: " + ", ".join(args.user)
    if phase and phase != "?":
        title += " (faza %s)" % phase
    names = {"audit": "audit log API servera", "falco": "Falco", "tetragon": "Tetragon", "eventy": "eventy K8s",
             "host": "lista plików hosta"}
    missing = [names[s] for s in SOURCES if not stats[s].read]
    ctx = {"title": one_line(title), "missing": "Brak danych w paczce: %s." % ", ".join(missing) if missing else ""}
    out = {"tsv": render_tsv, "md": render_md, "svg": render_svg}[args.format](chosen, ctx)

    if args.output:
        with open(target, "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
    else:
        # Bez względu na locale (np. LANG=C) wynik jest w UTF-8
        stream = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="\n", write_through=True)
        try:
            stream.write(out)
        except BrokenPipeError:           # np. | head
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        stream.detach()

    err = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace", write_through=True)
    print("Paczka: %s; wybór: %s" % (os.path.basename(package), title.split(": ", 1)[1]), file=err)
    print_balance(stats, err)
    withheld = sum(len(MARKER_RE.findall("\t".join(r))) for r in rows_of(chosen))
    print("Pominięte sekrety (znaczniki w wyniku): %d; oryginały są w paczce" % withheld, file=err)
    if ctx.get("shortened"):
        print("SVG: %d opisów skróconych na rysunku, pełna treść w dymkach (<title>) i w formacie tsv" % ctx["shortened"],
              file=err)
    if not chosen:
        print("UWAGA: żaden wpis nie spełnia kryteriów wyboru", file=err)
    err.detach()
    return 0


if __name__ == "__main__":
    sys.exit(main())
