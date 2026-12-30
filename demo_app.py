#!/usr/bin/env python3
"""Local intentionally-vulnerable demo (SQLite, localhost only) for SQLTutor practice.

Endpoints:
  /search?id=1            numeric context, concatenated (the bug)
  /safe?id=1              numeric context, parameterized (the fix)
  /search_name?name=keyboard   string context, concatenated (the bug)
  /safe_name?name=keyboard     string context, parameterized (the fix)
  /search_multi?id=1&name=keyboard  two params, both concatenated (the bug)
  /safe_multi?id=1&name=keyboard    two params, both parameterized (the fix)
  POST /search_post  form id=1      concatenated (the bug)
  POST /safe_post    form id=1      parameterized (the fix)
  POST /search_json  JSON {"name": "keyboard"}  concatenated (the bug)
  POST /safe_json    JSON {"name": "keyboard"}  parameterized (the fix)
  /search_cookie   Cookie id=1 concatenated (the bug); /safe_cookie parameterized
  /search_header   header X-User-Id: 1 concatenated (the bug); /safe_header parameterized

SQLite has no native SLEEP, so we register sleep(seconds) (capped at 5s)
to simulate MySQL-style SLEEP() for the time-delay probe lesson.
Never deploy this anywhere reachable.
"""
import json, sqlite3, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

db = sqlite3.connect(":memory:", check_same_thread=False)
_lock = threading.Lock()
db.execute("CREATE TABLE products(id INTEGER, name TEXT, price INTEGER)")
db.executemany("INSERT INTO products VALUES(?,?,?)",
               [(1, "keyboard", 299), (2, "mouse", 129), (3, "monitor", 1299)])


def _sleep(seconds):
    time.sleep(min(max(float(seconds), 0), 5))  # cap: demo only, keep it harmless
    return 1


db.create_function("sleep", 1, _sleep)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(p.query))
        try:
            with _lock:
                if p.path == "/safe":
                    rows = db.execute("SELECT name,price FROM products WHERE id=?",
                                      (q.get("id", "1"),)).fetchall()
                elif p.path == "/search_name":  # deliberately vulnerable: string concatenation
                    rows = db.execute(
                        f"SELECT name,price FROM products WHERE name='{q.get('name', 'keyboard')}'"
                    ).fetchall()
                elif p.path == "/safe_name":
                    rows = db.execute("SELECT name,price FROM products WHERE name=?",
                                      (q.get("name", "keyboard"),)).fetchall()
                elif p.path == "/search_multi":  # deliberately vulnerable: both concatenated
                    rows = db.execute(
                        f"SELECT name,price FROM products WHERE id={q.get('id', '1')} "
                        f"AND name='{q.get('name', 'keyboard')}'"
                    ).fetchall()
                elif p.path in ("/search_cookie", "/safe_cookie"):
                    jar = dict(x.strip().split("=", 1) for x in
                               self.headers.get("Cookie", "id=1").split(";") if "=" in x)
                    if p.path == "/safe_cookie":
                        rows = db.execute("SELECT name,price FROM products WHERE id=?",
                                          (jar.get("id", "1"),)).fetchall()
                    else:  # deliberately vulnerable: Cookie value concatenated
                        rows = db.execute(
                            f"SELECT name,price FROM products WHERE id={jar.get('id', '1')}"
                        ).fetchall()
                elif p.path in ("/search_header", "/safe_header"):
                    uid = self.headers.get("X-User-Id", "1")
                    if p.path == "/safe_header":
                        rows = db.execute("SELECT name,price FROM products WHERE id=?",
                                          (uid,)).fetchall()
                    else:  # deliberately vulnerable: header value concatenated
                        rows = db.execute(
                            f"SELECT name,price FROM products WHERE id={uid}").fetchall()
                elif p.path == "/safe_multi":
                    rows = db.execute(
                        "SELECT name,price FROM products WHERE id=? AND name=?",
                        (q.get("id", "1"), q.get("name", "keyboard"))).fetchall()
                else:  # /search, deliberately vulnerable: numeric concatenation
                    rows = db.execute(
                        f"SELECT name,price FROM products WHERE id={q.get('id', '1')}"
                    ).fetchall()
            body = "\n".join(f"{n} {pr}" for n, pr in rows) or "no results"
        except Exception as e:
            body = f"sqlite3.OperationalError: {e}"
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


    def do_POST(self):
        p = urllib.parse.urlparse(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        try:
            if p.path in ("/search_json", "/safe_json"):
                q = {k: str(v) for k, v in json.loads(raw or "{}").items()}
            else:
                q = dict(urllib.parse.parse_qsl(raw))
            with _lock:
                if p.path == "/safe_post":
                    rows = db.execute("SELECT name,price FROM products WHERE id=?",
                                      (q.get("id", "1"),)).fetchall()
                elif p.path == "/search_json":
                    rows = db.execute(
                        f"SELECT name,price FROM products WHERE name='{q.get('name', 'keyboard')}'"
                    ).fetchall()
                elif p.path == "/safe_json":
                    rows = db.execute("SELECT name,price FROM products WHERE name=?",
                                      (q.get("name", "keyboard"),)).fetchall()
                else:  # /search_post, deliberately vulnerable
                    rows = db.execute(
                        f"SELECT name,price FROM products WHERE id={q.get('id', '1')}"
                    ).fetchall()
            body = "\n".join(f"{n} {pr}" for n, pr in rows) or "no results"
        except Exception as e:
            body = f"sqlite3.OperationalError: {e}"
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def make_server(port=8765):
    return ThreadingHTTPServer(("127.0.0.1", port), H)


if __name__ == "__main__":
    print("demo on http://127.0.0.1:8765/search?id=1  (safe: /safe?id=1, "
          "string: /search_name?name=keyboard, safe string: /safe_name?name=keyboard, "
          "multi: /search_multi?id=1&name=keyboard, safe multi: /safe_multi?id=1&name=keyboard, "
          "POST form: /search_post /safe_post, POST JSON: /search_json /safe_json)")
    make_server().serve_forever()
