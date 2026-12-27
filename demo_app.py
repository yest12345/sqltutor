#!/usr/bin/env python3
"""Local intentionally-vulnerable demo (SQLite, localhost only) for SQLTutor practice.

Endpoints:
  /search?id=1            numeric context, concatenated (the bug)
  /safe?id=1              numeric context, parameterized (the fix)
  /search_name?name=keyboard   string context, concatenated (the bug)
  /safe_name?name=keyboard     string context, parameterized (the fix)
  /search_multi?id=1&name=keyboard  two params, both concatenated (the bug)
  /safe_multi?id=1&name=keyboard    two params, both parameterized (the fix)

SQLite has no native SLEEP, so we register sleep(seconds) (capped at 5s)
to simulate MySQL-style SLEEP() for the time-delay probe lesson.
Never deploy this anywhere reachable.
"""
import sqlite3, threading, time, urllib.parse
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


def make_server(port=8765):
    return ThreadingHTTPServer(("127.0.0.1", port), H)


if __name__ == "__main__":
    print("demo on http://127.0.0.1:8765/search?id=1  (safe: /safe?id=1, "
          "string: /search_name?name=keyboard, safe string: /safe_name?name=keyboard, "
          "multi: /search_multi?id=1&name=keyboard, safe multi: /safe_multi?id=1&name=keyboard)")
    make_server().serve_forever()
