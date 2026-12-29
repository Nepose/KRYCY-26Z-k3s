#!/usr/bin/env python3
"""Testy triage/timeline.py na syntetycznych paczkach (bez klastra i bez prawdziwych dowodów).

Uruchomienie: python3 tests/unit/test_timeline.py
"""
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("TIMELINE") or os.path.join(HERE, "..", "..", "triage", "timeline.py")
FAKE_JWT = "eyJhbGciOiJGQUtFIn0.eyJmYWtlIjoidGFrIn0.Tm90QVJlYWxTaWduYXR1cmU"
FAKE_K3S = "K10" + "0123456789abcdef" * 2 + "::server:nieprawdziwy"
ATTACKER = "system:serviceaccount:lab:atakujacy"


def audit(ident, second, verb="get", resource="pods", ns="lab", name="ofiara", sub=None, user="admin",
          stage="ResponseComplete", staged=None, code=200, **more):
    stamp = "2026-01-02T10:00:%sZ"
    ref = {"resource": resource, "namespace": ns, "name": name, "subresource": sub}
    rec = {"kind": "Event", "auditID": ident, "stage": stage, "verb": verb, "requestURI": "/api/v1/x",
           "user": {"username": user}, "sourceIPs": ["192.0.2.10"], "userAgent": "kubectl/v0 (test)",
           "objectRef": {k: v for k, v in ref.items() if v}, "responseStatus": {"code": code},
           "requestReceivedTimestamp": stamp % second, "stageTimestamp": stamp % (staged or second)}
    rec.update(more)
    return rec


def falco(second, ns="lab", rule="Regula testowa", cmdline="cat /etc/shadow", pod="ofiara"):
    return {"time": "2026-01-02T10:00:%sZ" % second, "rule": rule, "priority": "Warning", "source": "syscall",
            "tags": ["T1611", "krycy"], "output": "opis",
            "output_fields": {"k8s.ns.name": ns, "k8s.pod.name": pod, "container.name": "tool",
                              "user.name": "root", "proc.cmdline": cmdline}}


def tetragon(second, kind="process_exec", ns="lab", binary="/bin/cat", args="/etc/shadow", **more):
    proc = {"binary": binary, "arguments": args, "uid": 0, "ns": {"mnt": {"is_host": True}},
            "pod": {"namespace": ns, "name": "ofiara", "container": {"name": "tool"}} if ns else None}
    ev = {"process": proc, "parent": {"binary": "/bin/sh"}}
    ev.update(more)
    return {kind: ev, "node_name": "wezel-1", "time": "2026-01-02T10:00:%sZ" % second}


def jsonl(records):
    return "".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in records)


class TimelineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="timeline-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.pkg = os.path.join(self.tmp, "paczka")
        self.write("00-metadata.txt", "analityk:      test@test\ncel:           pod lab/ofiara\nfaza labu:     B\n")
        os.makedirs(os.path.join(self.pkg, "50-telemetry"))

    def write(self, name, data):
        path = os.path.join(self.pkg, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return path

    def put_audit(self, records):
        self.write("50-telemetry/audit.log.gz", gzip.compress(jsonl(records).encode()))

    def put_rotated(self, files):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        self.write("50-telemetry/audit-rotated.tar.gz", buf.getvalue())

    def put_events(self):
        with open(os.path.join(HERE, "fixtures", "events-all.yaml"), "rb") as f:
            self.write("40-cluster/events-all.yaml", f.read())

    def run_cli(self, *args, rc=0):
        p = subprocess.run([sys.executable, "-B", SCRIPT, self.pkg] + list(args), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=dict(os.environ, LC_ALL="C"))
        out, err = p.stdout.decode("utf-8"), p.stderr.decode("utf-8")
        self.assertEqual(p.returncode, rc, err)
        return out, err

    def rows(self, *args):
        out, err = self.run_cli(*args)
        lines = out.rstrip("\n").split("\n")
        self.assertEqual(lines[0].split("\t"), ["czas_utc", "źródło", "kto", "co", "szczegóły"])
        table = [dict(zip(("t", "source", "who", "what", "details"), x.split("\t"))) for x in lines[1:]]
        for line in lines[1:]:
            self.assertEqual(line.count("\t"), 4, line)
        return table, err

    def balance(self, err, source):
        m = re.search(r"^%s:\s+wczytano (\d+), wybrano (\d+), pominięto (\d+).*nieczytelne (\d+)" % source, err, re.M)
        self.assertTrue(m, err)
        return tuple(map(int, m.groups()))

    # --- scalanie i czas ---

    def test_merges_all_sources_in_time_order(self):
        self.put_audit([audit("a2", "05.000000", verb="delete"), audit("a1", "01.000000", verb="create")])
        self.write("50-telemetry/falco-wezel-1.jsonl", jsonl([falco("02.100000000"), falco("04.123456789")]))
        self.put_events()
        self.write("30-node/host-recent-files.tsv",
                   "CTIME\tMTIME\tUSER\tMODE\tSIZE\tPATH\n"
                   "2026-01-02+11:00:04.5000000000\t2020-01-01+00:00:00.0000000000\troot\t644\t27\t/marker\n"
                   "2026-01-02+11:00:04.6000000000\t2026-01-02+11:00:04.6000000000\troot\t644\t27\t/var/lib/szum\n")
        self.write("30-node/journal-k3s.txt", "2026-01-02T11:00:00.000001+01:00 wezel-1 k3s[1]: start\n")
        self.write("collection.log", "2026-01-02T10:01:00Z\trc=0\t30-node/\twęzeł wezel-1\n")
        rows, err = self.rows()
        self.assertEqual([(r["t"][11:], r["source"]) for r in rows], [
            ("10:00:01.000Z", "audit"), ("10:00:01.500Z", "eventy"), ("10:00:02.100Z", "falco"),
            ("10:00:02.250Z", "eventy"), ("10:00:03Z", "eventy"), ("10:00:04.123Z", "falco"),
            ("10:00:04.500Z", "host"), ("10:00:05.000Z", "audit")])
        marker = rows[6]
        self.assertIn("/marker", marker["what"])
        self.assertIn("węzeł=wezel-1", marker["details"])
        self.assertIn("mtime inny niż ctime", marker["details"])
        self.assertEqual(self.balance(err, "host"), (2, 1, 1, 0))
        self.assertIn("/var/lib/szum", self.run_cli("--host-path", "/var/lib/")[0])

    def test_events_yaml(self):
        self.put_events()
        rows, err = self.rows()
        self.assertEqual(self.balance(err, "eventy"), (4, 3, 1, 1))     # 1 event bez czasu = nieczytelny
        pulled, backoff = rows[1], rows[2]
        self.assertIn("can be accessed by the pod", pulled["details"])
        self.assertIn("Back-off: kontener 'tool' nie wstaje", backoff["details"])
        self.assertIn("×7, ostatnio 2026-01-02T10:05:00Z", backoff["details"])
        self.assertIn("dokładnością do 1 s", backoff["details"])
        foreign = [r for r in self.rows("--all")[0] if "(ns obcy)" in r["what"]]
        self.assertEqual(len(foreign), 1)
        self.assertIn('linia 1¶linia "2" z odwrotnym \\ ukośnikiem', foreign[0]["details"])
        self.assertIn("tekstu, który kubectl zawija", foreign[0]["details"])

    def test_since_until(self):
        self.put_audit([audit("a%d" % i, "%02d.000000" % i) for i in range(1, 6)])
        self.put_events()
        rows, err = self.rows("--since", "2026-01-02T11:00:04+01:00", "--until", "2026-01-02T10:00:04")
        # BackOff zaczął się wcześniej, ale trwał do 10:05, więc należy do okna
        self.assertEqual([r["source"] for r in rows], ["eventy", "audit"])
        self.assertEqual(self.balance(err, "audit"), (5, 1, 4, 0))
        self.assertIn("poza zakresem czasu: 4", err)

    # --- audit log ---

    def test_deduplicates_by_id_and_stage(self):
        self.put_audit([audit("a1", "01.000000"), audit("a1", "01.000000"), audit("a2", "02.000000")])
        rows, err = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertIn("duplikaty 1", err)

    def test_rotated_logs(self):
        old = jsonl([audit("r1", "01.000000"), audit("wspolny", "03.000000")]).encode()
        older = gzip.compress(jsonl([audit("r0", "00.500000")]).encode())
        self.put_rotated({"audit-2026-01-02T10-00-03.000.log": old, "audit-2026-01-01T00-00-00.000.log.gz": older})
        self.put_audit([audit("wspolny", "03.000000"), audit("biezacy", "04.000000")])
        rows, err = self.rows()
        self.assertEqual([r["t"][17:23] for r in rows], ["00.500", "01.000", "03.000", "04.000"])
        self.assertIn("duplikaty 1", err)

    def test_phase_a_empty_audit(self):
        self.write("50-telemetry/audit.log.gz", b"")
        self.put_events()
        rows, err = self.rows()
        self.assertEqual({r["source"] for r in rows}, {"eventy"})
        self.assertEqual(self.balance(err, "audit"), (0, 0, 0, 0))
        self.assertIn("audit.log.gz jest pusty", err)
        self.assertIn("brak plików falco", err)
        self.assertIn("Brak danych w paczce: audit log API servera, Falco", self.run_cli("--format", "svg")[0])

    def test_damaged_audit_keeps_readable_part(self):
        lines = [audit("a%d" % i, "%02d.000000" % i, note=os.urandom(3000).hex()) for i in range(40)]
        data = gzip.compress(jsonl(lines).encode())
        self.write("50-telemetry/audit.log.gz", data[:len(data) // 2])
        rows, err = self.rows()
        self.assertGreater(len(rows), 5)
        self.assertLess(len(rows), 40)
        self.assertIn("uszkodzony lub ucięty", err)

    def test_unparsable_lines_are_counted(self):
        self.put_audit([audit("a1", "01.000000"), "{to nie json", '{"auditID": "x"}', "[]"])
        self.write("50-telemetry/falco-wezel-1.jsonl", jsonl(
            ["Mon Jan  1 10:00:00 2026: Falco version: 0", "   /etc/falco.yaml", falco("02.0"), "{ucięte"]))
        rows, err = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(self.balance(err, "audit"), (1, 1, 0, 3))
        self.assertEqual(self.balance(err, "falco"), (1, 1, 0, 1))
        self.assertIn("linie tekstu startowego (nie JSON) 2", err)

    def exec_pair(self):
        uri = ("/api/v1/namespaces/lab/pods/ofiara/exec?command=sh&command=-c&command=echo+a%0Aid+%7C+cat"
               "&container=tool&stdout=true")
        common = dict(sub="exec", user=ATTACKER, requestURI=uri, code=101)
        return [audit("e1", "01.000000", stage="ResponseStarted", staged="01.010000", **common),
                audit("e1", "01.000000", staged="09.000000", **common)]

    def test_exec_session_shows_both_stages(self):
        self.put_audit(self.exec_pair())
        rows, _ = self.rows()
        self.assertEqual([r["t"][17:23] for r in rows], ["01.000", "09.000"])
        self.assertIn("początek sesji", rows[0]["what"])
        self.assertIn("polecenie: sh -c „echo a¶id | cat”", rows[0]["details"])
        self.assertIn("kontener=tool", rows[0]["details"])
        self.assertIn("koniec sesji", rows[1]["what"])
        self.assertIn("trwało 8 s", rows[1]["details"])
        self.assertIn("jak we wpisie początku", rows[1]["details"])
        # Gdy początek wypada poza okno, polecenie musi być przy końcu
        only_end, _ = self.rows("--since", "2026-01-02T10:00:05Z")
        self.assertEqual(len(only_end), 1)
        self.assertIn("polecenie: sh -c", only_end[0]["details"])

    def test_exec_without_end(self):
        self.put_audit(self.exec_pair()[:1])
        self.assertIn("końca brak w logu", self.rows()[0][0]["what"])

    def test_pod_flags_and_token_origin(self):
        spec = {"hostPID": True, "volumes": [{"name": "r", "hostPath": {"path": "/"}}], "containers": [
            {"name": "tool", "image": "busybox", "securityContext": {"privileged": True}}]}
        extra = {"authentication.kubernetes.io/pod-name": ["zrodlowy"],
                 "authentication.kubernetes.io/node-name": ["wezel-1"]}
        created = audit("a1", "01.0", verb="create", code=201, requestObject={"spec": spec})
        created["user"] = {"username": ATTACKER, "extra": extra}
        denied = audit("a2", "02.0", code=403, annotations={"authorization.k8s.io/decision": "forbid"})
        self.put_audit([created, denied])
        rows, _ = self.rows()
        for part in ("HTTP 201", "IP 192.0.2.10", "hostPID=true", "privileged=true", "hostPath=/",
                     "żądanie z poda zrodlowy (węzeł wezel-1)"):
            self.assertIn(part, rows[0]["details"])
        self.assertIn("HTTP 403 (odmowa RBAC)", rows[1]["details"])

    # --- wybór ---

    def selection_package(self):
        self.put_audit([
            audit("a1", "01.0"),                                                     # obiekt w namespace
            audit("a2", "02.0", resource="secrets", ns="obcy", user=ATTACKER),       # konto z namespace'u, gdzie indziej
            audit("a3", "03.0", resource="namespaces", ns="lab", name="lab"),
            audit("a4", "04.0", verb="create", resource="selfsubjectrulesreviews", ns=None, name=None,
                  user="obcy-uzytkownik", requestObject={"spec": {"namespace": "lab"}}),
            audit("a5", "05.0", ns="obcy"),
            audit("a6", "06.0", ns="lab-2"),                                         # tylko podobna nazwa
            audit("a7", "07.0", ns="obcy", user="system:serviceaccount:lab-2:x")])
        self.write("50-telemetry/falco-wezel-1.jsonl", jsonl([falco("01.5"), falco("02.5", ns="obcy"),
                                                              falco("03.5", ns=None, pod=None)]))

    def test_namespace_selection_counts(self):
        self.selection_package()
        rows, err = self.rows()
        self.assertEqual(self.balance(err, "audit"), (7, 4, 3, 0))
        self.assertEqual(self.balance(err, "falco"), (3, 1, 2, 0))
        self.assertIn("poza namespace: 3", err)
        self.assertTrue(any("(ns obcy)" in r["what"] for r in rows))
        _, err = self.rows("--ns", "obcy")
        self.assertEqual(self.balance(err, "audit"), (7, 3, 4, 0))
        rows, err = self.rows("--all")
        self.assertEqual(len(rows), 10)
        self.assertEqual(self.balance(err, "audit"), (7, 7, 0, 0))

    def test_user_narrows_audit_only(self):
        self.selection_package()
        rows, err = self.rows("--user", "lab:atakujacy", "lab-2:x")
        self.assertEqual([r["who"] for r in rows if r["source"] == "audit"],
                         [ATTACKER, "system:serviceaccount:lab-2:x"])
        self.assertIn("inny użytkownik: 5", err)
        self.assertEqual(self.balance(err, "falco"), (3, 1, 2, 0))

    # --- sekrety i treść od atakującego ---

    def test_secrets_are_withheld_visibly(self):
        env = [{"name": "API_TOKEN", "value": "wartosc-testowa"},
               {"name": "DB", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}]
        uri = ("/api/v1/namespaces/lab/pods/ofiara/exec?command=curl&command=-u&command=x"
               "&command=--password%3Dtajnehaslo&command=https%3A%2F%2Fjan%3Atajneurl%40example.test")
        self.put_audit([
            audit("a1", "01.0", verb="create",
                  requestObject={"spec": {"containers": [{"name": "c", "image": "i", "env": env}]}}),
            audit("a2", "02.0", sub="exec", requestURI=uri)])
        self.write("50-telemetry/falco-wezel-1.jsonl", jsonl([
            falco("03.0", cmdline="wget --header Authorization: Bearer %s https://x" % FAKE_JWT),
            falco("04.0", cmdline="sh -c echo %s" % FAKE_K3S),
            falco("05.0", cmdline="sh -c TOKEN=$(cat /sa/token); grep '^API_TOKEN=' x --secret-file $F")]))
        for fmt in ("tsv", "md", "svg"):
            out, err = self.run_cli("--format", fmt)
            for secret in (FAKE_JWT, FAKE_JWT[:20], FAKE_K3S, "wartosc-testowa", "tajnehaslo", "tajneurl"):
                self.assertNotIn(secret, out, fmt)
            self.assertIn("(znaczniki w wyniku): 5;", err)
        rows, _ = self.rows()
        self.assertIn("API_TOKEN=[pominięto wartość, 15 znaków]", rows[0]["details"])
        self.assertIn("DB z secretKeyRef s/k", rows[0]["details"])
        self.assertIn("--password=[pominięto wartość, 10 znaków]", rows[1]["details"])
        self.assertIn("jan:[pominięto wartość, 8 znaków]@example.test", rows[1]["details"])
        self.assertIn("Bearer [pominięto token, %d znaków] https://x" % len(FAKE_JWT), rows[2]["details"])
        # Odwołanie do zmiennej albo pusty wzorzec to nie sekret, więc zostaje
        self.assertIn("TOKEN=$(cat /sa/token); grep '^API_TOKEN=' x --secret-file $F", rows[4]["details"])

    def test_ordinary_text_is_not_withheld(self):
        self.put_audit([])
        self.write("50-telemetry/falco-wezel-1.jsonl", jsonl([falco("01.0", cmdline="ls lab/env-secretref to x")]))
        self.assertIn("ls lab/env-secretref to x", self.rows()[0][0]["details"])

    def test_control_characters_cannot_forge_rows(self):
        self.write("50-telemetry/falco-wezel-1.jsonl", jsonl(
            [falco("01.0", cmdline="x\n2026-01-01\tfalszywy\r\x1b[31m | a <b> `c`")]))
        rows, _ = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertNotIn("\x1b", rows[0]["details"])
        self.assertIn("\\u001b", rows[0]["details"])
        md, _ = self.run_cli("--format", "md")
        last = md.rstrip("\n").split("\n")[-1]
        self.assertEqual(len(re.findall(r"(?<!\\)\|", last)), 6)

    # --- formaty i użycie ---

    def test_svg_is_valid_and_keeps_every_entry(self):
        self.put_audit([audit("a%d" % i, "%02d.000000" % i) for i in range(1, 9)] + self.exec_pair())
        self.put_events()
        out, _ = self.run_cli("--format", "svg")
        root = ET.fromstring(out)
        tooltips = "\n".join(t.text for t in root.iter("{http://www.w3.org/2000/svg}title"))
        rows, _ = self.rows()
        for r in rows:
            self.assertIn(" | ".join((r["t"], r["source"], r["who"], r["what"])), tooltips)
        self.assertNotIn("http", out.replace("http://www.w3.org/2000/svg", ""))    # nic z zewnątrz
        width = float(root.get("width"))
        for t in root.iter("{http://www.w3.org/2000/svg}text"):
            self.assertLess(float(t.get("x")), width)

    def test_never_writes_into_package(self):
        self.put_audit([audit("a1", "01.0")])
        _, err = self.run_cli("-o", os.path.join(self.pkg, "os.tsv"), rc=2)
        self.assertIn("nie może trafić do paczki", err)
        self.assertFalse(os.path.exists(os.path.join(self.pkg, "os.tsv")))
        target = os.path.join(self.tmp, "os.tsv")
        out, _ = self.run_cli("-o", target)
        self.assertEqual(out, "")
        with open(target, encoding="utf-8") as f:
            self.assertEqual(f.read(), self.run_cli()[0])

    def test_no_namespace_is_an_error(self):
        os.remove(os.path.join(self.pkg, "00-metadata.txt"))
        self.put_audit([audit("a1", "01.0")])
        self.assertIn("podaj --ns albo --all", self.run_cli(rc=2)[1])
        self.assertEqual(len(self.rows("--ns", "lab")[0]), 1)
        self.run_cli("--since", "wczoraj", "--all", rc=2)

    # --- Tetragon ---

    def test_tetragon_kprobe_exec_and_exit(self):
        events = [
            tetragon("01.100000000", "process_kprobe", binary="/usr/bin/nsenter", args="--target 1 --mount",
                     policy_name="krycy-01", function_name="__arm64_sys_setns", tags=["krycy", "T1611"],
                     message="KRYCY: setns() z kontenera (T1611)"),
            tetragon("01.200000000", args="/etc/shadow"),
            tetragon("01.300000000", "process_exit"),
            tetragon("01.400000000", binary="/bin/wget", args="--header Authorization: Bearer %s https://api" % FAKE_JWT),
            tetragon("01.500000000", ns="inny"),
            "to nie jest JSON",
        ]
        events[0]["process_kprobe"]["args"] = [{"int_arg": 3}, {"int_arg": 134217728}]
        self.write("50-telemetry/tetragon-wezel-1.jsonl.gz", gzip.compress(jsonl(events).encode()))
        table, err = self.rows()
        rows = [r for r in table if r["source"] == "tetragon"]
        self.assertEqual([r["what"] for r in rows],
                         ["KRYCY: setns() z kontenera (T1611)", "uruchomienie cat", "uruchomienie wget"])
        self.assertIn("__arm64_sys_setns(3, 134217728)", rows[0]["details"])
        self.assertIn("ATT&CK T1611", rows[0]["details"])
        self.assertIn("w przestrzeni mnt hosta", rows[1]["details"])
        self.assertNotIn(FAKE_JWT, "\n".join(r["details"] for r in rows))
        self.assertRegex(rows[2]["details"], r"Bearer \[pominięto token, \d+ znaków\]")
        # 5 zdarzeń JSON: 3 wybrane, koniec procesu i inny namespace pominięte jawnie; linia tekstu nieczytelna
        self.assertEqual(self.balance(err, "tetragon"), (5, 3, 2, 1))
        self.assertIn("koniec procesu (process_exit): 1", err)
        self.assertIn("poza namespace: 1", err)

    def test_tetragon_missing_is_reported(self):
        self.put_audit([audit("a1", "01.0")])
        out, err = self.run_cli("--format", "svg")
        self.assertIn("brak plików tetragon", err)
        self.assertIn("Tetragon", out)    # „Brak danych w paczce: …, Tetragon” na rysunku


if __name__ == "__main__":
    unittest.main()
