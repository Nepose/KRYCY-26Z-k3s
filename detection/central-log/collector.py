#!/usr/bin/env python3
"""Odbiornik logów poza klastrem (K.4, K.5): działa na stacji analityka, dane wysyła Fluent Bit z węzłów.

Po co: logi kontenera giną razem z podem, a root na węźle (scenariusz 1) może skasować resztę.
Tego, co już dotarło tutaj, z węzła usunąć się nie da: odbiornik tylko dopisuje.

  collector.py serve   --host IP --port 18080 --token-file PLIK --dir KATALOG
  collector.py verify  --dir KATALOG [--live]    sprawdza łańcuch sum (czy nikt nie zmienił zapisanych danych)
  collector.py extract --dir KATALOG --ns NS --pod POD   logi kontenerów danego poda (JSONL na stdout)

Układ katalogu: <węzeł>/<strumień>.jsonl oraz ledger.tsv, w którym każda porcja ma długość, SHA-256
i sumę łańcuchową (SHA-256 z poprzedniego ogniwa i bieżącej sumy). Zmiana, usunięcie albo zamiana porcji
psuje łańcuch. Kto ma prawo zapisu do całego katalogu, może przeliczyć łańcuch od nowa, więc ostatnie
ogniwo (wypisuje je verify) trzeba zachować osobno, np. w notatkach z incydentu.
Transport w labie to HTTP z tokenem w sieci host-only. W środowisku produkcyjnym: TLS.
"""
import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LEDGER = "ledger.tsv"
GENESIS = "0" * 64
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}")
MAX_BODY = 64 * 1024 * 1024
LOCK = threading.Lock()


def chain(previous, digest):
    return hashlib.sha256((previous + digest).encode()).hexdigest()


def read_ledger(base):
    path = os.path.join(base, LEDGER)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [line.rstrip("\n").split("\t") for line in f if line.strip()]


def append(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def make_handler(base, token):
    rows = read_ledger(base)
    state = {"last": rows[-1][6] if rows else GENESIS}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def reply(self, code, text):
            body = text.encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.reply(200, "krycy-collector\n")

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                self.close_connection = True
                return self.reply(413, "zła długość\n")
            data = self.rfile.read(length)
            given = self.headers.get("Authorization", "")
            if not hmac.compare_digest(given.encode(), ("Bearer " + token).encode()):
                return self.reply(401, "zły token\n")
            node, stream = self.headers.get("X-Node", ""), self.headers.get("X-Stream", "")
            if not (NAME.fullmatch(node) and NAME.fullmatch(stream)):
                return self.reply(400, "brak lub błędny X-Node / X-Stream\n")
            if not data.endswith(b"\n"):
                data += b"\n"
            digest = hashlib.sha256(data).hexdigest()
            now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
            with LOCK:
                os.makedirs(os.path.join(base, node), mode=0o700, exist_ok=True)
                append(os.path.join(base, node, stream + ".jsonl"), data)
                link = chain(state["last"], digest)
                row = [now, self.client_address[0], node, stream, str(len(data)), digest, link]
                append(os.path.join(base, LEDGER), ("\t".join(row) + "\n").encode())
                state["last"] = link
            self.reply(200, "ok\n")

        def log_message(self, fmt, *args):
            if len(args) > 1 and str(args[1]) != "200":
                sys.stderr.write("%s %s\n" % (self.client_address[0], fmt % args))

    return Handler


def serve(args):
    with open(args.token_file, encoding="utf-8") as f:
        token = f.read().strip()
    if len(token) < 32:
        sys.exit("token ma mniej niż 32 znaki")
    os.makedirs(args.dir, mode=0o700, exist_ok=True)
    if verify(args) != 0:
        sys.exit("istniejące dane nie zgadzają się z ledger.tsv; nie dopisuję do nich")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(args.dir, token))
    print("odbiornik słucha na %s:%d, katalog %s" % (args.host, args.port, args.dir), flush=True)
    server.serve_forever()


def verify(args):
    last, files, errors = GENESIS, {}, 0
    rows = read_ledger(args.dir)
    for number, row in enumerate(rows, 1):
        _, _, node, stream, size, digest, link = row
        path = os.path.join(args.dir, node, stream + ".jsonl")
        if path not in files:
            files[path] = open(path, "rb") if os.path.exists(path) else None
        handle = files[path]
        data = handle.read(int(size)) if handle else b""
        if hashlib.sha256(data).hexdigest() != digest:
            print("BŁĄD: porcja %d (%s/%s) nie zgadza się z sumą" % (number, node, stream))
            errors += 1
        if chain(last, digest) != link:
            print("BŁĄD: przerwany łańcuch przy porcji %d" % number)
            errors += 1
        last = link
    for path, handle in files.items():
        if handle:
            extra = len(handle.read())
            handle.close()
            if extra and getattr(args, "live", False):
                # Odbiornik działa: porcja mogła trafić do pliku przed wpisem do rejestru
                print("UWAGA: %s ma %d B spoza rejestru (zapis w toku?)" % (path, extra))
            elif extra:
                print("BŁĄD: %s ma %d B spoza rejestru" % (path, extra))
                errors += 1
    print("porcji: %d, błędów: %d, ostatnie ogniwo: %s" % (len(rows), errors, last))
    return 1 if errors else 0


def extract(args):
    found = 0
    for node in sorted(os.listdir(args.dir)):
        path = os.path.join(args.dir, node, "containers.jsonl")
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    meta = json.loads(line).get("kubernetes") or {}
                except ValueError:
                    print("pominięta uszkodzona linia w %s" % path, file=sys.stderr)
                    continue
                if meta.get("namespace_name") == args.ns and meta.get("pod_name") == args.pod:
                    sys.stdout.write(line)
                    found += 1
    print("linii: %d" % found, file=sys.stderr)
    return 0


def main():
    parser = argparse.ArgumentParser(description="Odbiornik logów klastra (K.4, K.5)")
    sub = parser.add_subparsers(dest="command", required=True)
    commands = {"serve": serve, "verify": verify, "extract": extract}
    for name in commands:
        p = sub.add_parser(name)
        p.add_argument("--dir", required=True)
        if name == "serve":
            p.add_argument("--host", required=True)
            p.add_argument("--port", type=int, default=18080)
            p.add_argument("--token-file", required=True)
        if name == "extract":
            p.add_argument("--ns", required=True)
            p.add_argument("--pod", required=True)
        if name == "verify":
            p.add_argument("--live", action="store_true",
                           help="odbiornik działa: niezarejestrowany koniec pliku to ostrzeżenie, nie błąd")
    args = parser.parse_args()
    sys.exit(commands[args.command](args))


if __name__ == "__main__":
    main()
