import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import re
import secrets
import sqlite3
from threading import Lock
import time
from urllib.parse import urlsplit


MIN_INTERVAL = 1000
MAX_INTERVAL = 60000
MAX_BODY = 65536
CLOCK_TOLERANCE = 30000


def now_ms():
    return time.time_ns() // 1_000_000


def json_bytes(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def bounded_int(value, minimum=0, maximum=2**53 - 1):
    return type(value) is int and minimum <= value <= maximum


class Store:
    def __init__(self, path, clock=now_ms):
        self.clock = clock
        self.lock = Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY, secret BLOB NOT NULL, interval_ms INTEGER NOT NULL,
                created_ms INTEGER NOT NULL, last_ms INTEGER, last_seq INTEGER NOT NULL DEFAULT 0,
                client_ms INTEGER, uptime_ms INTEGER, state TEXT NOT NULL DEFAULT 'open',
                missing INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, seq INTEGER NOT NULL,
                received_ms INTEGER NOT NULL, verified INTEGER NOT NULL, body BLOB
            );
            CREATE INDEX IF NOT EXISTS reports_by_session ON reports(session_id);
            CREATE TABLE IF NOT EXISTS flags (
                id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, report_id INTEGER,
                at_ms INTEGER NOT NULL, code TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS flags_by_session ON flags(session_id);
        """)

    def flag(self, sid, at, code, report_id=None):
        self.db.execute("INSERT INTO flags(session_id,report_id,at_ms,code) VALUES(?,?,?,?)",
                        (sid, report_id, at, code))

    def sweep(self):
        with self.lock, self.db:
            self.expire(self.clock())

    def expire(self, at):
        quiet = "COALESCE(last_ms, created_ms)"
        for row in self.db.execute(
                f"""SELECT * FROM sessions WHERE state='open'
                    AND (missing=0 AND ? - {quiet} >= 3*interval_ms
                         OR ? - {quiet} >= 6*interval_ms)""", (at, at)).fetchall():
            sid = row["id"]
            if not row["missing"]:
                self.flag(sid, at, "missing_reports")
                self.db.execute("UPDATE sessions SET missing=1 WHERE id=?", (sid,))
            since = row["last_ms"] if row["last_ms"] is not None else row["created_ms"]
            if at - since >= 6 * row["interval_ms"]:
                self.flag(sid, at, "abrupt_end")
                self.db.execute("UPDATE sessions SET state='abrupt' WHERE id=?", (sid,))

    def start(self, request):
        interval = request.get("interval_ms")
        if not bounded_int(interval, MIN_INTERVAL, MAX_INTERVAL):
            return 400, {"error": "interval_ms must be 1000..60000"}
        sid = secrets.token_hex(16)
        key = secrets.token_bytes(32)
        at = self.clock()
        with self.lock, self.db:
            self.expire(at)
            self.db.execute("INSERT INTO sessions(id,secret,interval_ms,created_ms) VALUES(?,?,?,?)",
                            (sid, key, interval, at))
        return 201, {"session_id": sid, "key": key.hex()}

    def ingest(self, request, body, mac):
        sid = request.get("session_id")
        seq = request.get("seq")
        if not isinstance(sid, str) or not re.fullmatch(r"[0-9a-f]{32}", sid) or not bounded_int(seq, 1):
            return 400, {"error": "invalid session_id or seq"}
        at = self.clock()
        with self.lock, self.db:
            self.expire(at)
            session = self.db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
            if session is None:
                return 404, {"error": "unknown session"}
            expected = hmac.digest(session["secret"], body + b"\n" + str(seq).encode("ascii"), "sha256").hex()
            if not mac or not re.fullmatch(r"[0-9a-f]{64}", mac) or not hmac.compare_digest(expected, mac):
                report_id = self.record(sid, seq, at)
                self.flag(sid, at, "bad_mac", report_id)
                return 401, {"error": "missing or invalid MAC"}
            if seq <= session["last_seq"]:
                report_id = self.record(sid, seq, at)
                self.flag(sid, at, "replay", report_id)
                return 409, {"error": "sequence already passed"}
            if session["state"] != "open":
                return 410, {"error": "session closed"}
            client = request.get("client_ms")
            uptime = request.get("uptime_ms")
            findings = request.get("findings")
            end = request.get("end")
            if (type(request.get("schema")) is not int or request["schema"] != 1
                    or not bounded_int(client) or not bounded_int(uptime)
                    or not bounded_int(request.get("scan_ms"))
                    or not isinstance(request.get("facts"), dict) or not isinstance(findings, list)
                    or type(end) is not bool
                    or not all(isinstance(item, dict) and item.get("severity") in ("info", "medium", "high")
                               and isinstance(item.get("check"), str) and isinstance(item.get("evidence"), str)
                               for item in findings)):
                return 400, {"error": "invalid report fields"}
            report_id = self.record(sid, seq, at, body)
            if seq != session["last_seq"] + 1:
                self.flag(sid, at, "sequence_gap", report_id)
            if abs(at - client) > CLOCK_TOLERANCE:
                self.flag(sid, at, "clock_skew", report_id)
            if session["uptime_ms"] is not None:
                elapsed = uptime - session["uptime_ms"]
                client_elapsed = client - session["client_ms"]
                if elapsed < 0 or abs(client_elapsed - elapsed) > CLOCK_TOLERANCE:
                    self.flag(sid, at, "clock_jump", report_id)
                if elapsed > 2 * session["interval_ms"] * (seq - session["last_seq"]):
                    self.flag(sid, at, "long_interval", report_id)
            if any(item["severity"] == "high" for item in findings):
                self.flag(sid, at, "high_finding", report_id)
            self.db.execute("""UPDATE sessions SET last_ms=?,last_seq=?,client_ms=?,uptime_ms=?,
                                missing=0,state=? WHERE id=?""",
                            (at, seq, client, uptime, "closed" if end else "open", sid))
        return 201, {"verified": True}

    def record(self, sid, seq, at, body=None):
        return self.db.execute(
            "INSERT INTO reports(session_id,seq,received_ms,verified,body) VALUES(?,?,?,?,?)",
            (sid, seq, at, int(body is not None), body)).lastrowid

    def read(self, sid=None):
        with self.lock, self.db:
            self.expire(self.clock())
            columns = "id,interval_ms,created_ms,last_ms,last_seq,state"
            if sid is None:
                rows = self.db.execute(
                    f"SELECT {columns} FROM sessions ORDER BY created_ms DESC LIMIT 100").fetchall()
                return 200, {"sessions": [self.summary(row) for row in rows]}
            row = self.db.execute(f"SELECT {columns} FROM sessions WHERE id=?", (sid,)).fetchone()
            if row is None:
                return 404, {"error": "unknown session"}
            data = self.summary(row)
            data["reports"] = [dict(item) for item in self.db.execute(
                """SELECT id,seq,received_ms,verified FROM reports
                   WHERE session_id=? ORDER BY id DESC LIMIT 100""", (sid,))]
            return 200, data

    def summary(self, row):
        data = dict(row)
        data["flags"] = [dict(flag) for flag in self.db.execute(
            """SELECT code,at_ms,report_id FROM flags
               WHERE session_id=? ORDER BY id DESC LIMIT 100""", (row["id"],))]
        return data


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(4)

    def reply(self, status, value):
        body = json_bytes(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = urlsplit(self.path).path
        if path not in ("/v1/session", "/v1/report"):
            self.reply(404, {"error": "unknown route"})
            return
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,5}", length) or not 0 < int(length) <= MAX_BODY:
            self.reply(413, {"error": "invalid body length"})
            return
        try:
            body = self.rfile.read(int(length))
            value = json.loads(body)
            if not isinstance(value, dict) or len(body) != int(length):
                raise ValueError
        except (ValueError, OSError, RecursionError):
            self.reply(400, {"error": "invalid JSON body"})
            return
        if path == "/v1/session":
            self.reply(*self.server.store.start(value))
        else:
            self.reply(*self.server.store.ingest(value, body, self.headers.get("X-RAC-MAC")))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/v1/sessions":
            self.reply(*self.server.store.read())
        elif re.fullmatch(r"/v1/sessions/[0-9a-f]{32}", path):
            self.reply(*self.server.store.read(path.rsplit("/", 1)[1]))
        else:
            self.reply(404, {"error": "unknown route"})


class Server(ThreadingHTTPServer):
    def __init__(self, port, store):
        self.store = store
        self.last_sweep = 0
        super().__init__(("127.0.0.1", port), Handler)

    def service_actions(self):
        tick = time.monotonic()
        if tick - self.last_sweep >= 1:
            self.store.sweep()
            self.last_sweep = tick


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", default="rac.sqlite3")
    args = parser.parse_args()
    with Server(args.port, Store(args.db)) as server:
        print(f"listening on http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
