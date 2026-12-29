#!/usr/bin/env python3
"""elvar_hook_hold: keeps one connection to Elvar open for the hook, so a call does not wait for a new one.

    elvar_hook_hold.py <state file>    started by elvar_agent_hook.py when it finds none

It only carries requests. Each call still reads the token, classifies and decides in its own process,
and every call still goes to Elvar, so a Stop or a revoked token bites on the next one. Nothing Elvar
answers is kept here.

WHO MAY SPEAK TO IT. It listens on loopback alone. The port and a secret are in <state file>, which
only this user can read; a caller proves it holds the secret before anything is read from it, and this
process proves the same before a caller sends the token.

WHERE IT SENDS. Elvar's door, or the one this user named in ~/.elvar/hook.conf, by that file's proxy:
never anywhere a caller alone names. TLS is checked against this computer's own store.

It ends when idle, after an hour in any case (so a changed certificate store is read again), when a
newer version of it or of the hook is installed, and when another has taken its place. Without it the
hook sends as it always did.
"""
from __future__ import annotations

import hmac
import importlib.util
import json
import os
import select
import socket
import sys
import threading
import time

IDLE_EXIT_S = 900.0
MAX_AGE_S = 3600.0
#: A kept connection can die without a word (a changed network, a laptop that slept). Used within
#: FRESH_S it is taken as it is; older, it is asked for an answer first; past REUSE_S it is closed
#: (the server was seen to hold one 130 s, and not 310 s).
FRESH_S = 10.0
REUSE_S = 110.0
PROBE_S = 1.5
KEPT_MAX = 4
TICK_S = 5.0
REQUEST_MAX = 4 * 1024 * 1024
BUSY_MAX = 32  # calls being carried at once; past it a caller goes its own way
UNKNOWN_MAX = 64  # connections that have not yet proved anything, each given GREET_S
GREET_S = 1.0


def _load_hook():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "elvar_agent_hook.py")
    spec = importlib.util.spec_from_file_location("elvar_agent_hook", path)
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    return hook


class Resident:
    def __init__(self, hook, state: str):
        self.hook, self.state = hook, state
        self.key = os.urandom(32)
        self.version = hook._hold_version()
        self.tls = hook._tls_context()
        self.kept: dict = {}  # where it goes -> [(connection, when last used, by both clocks)]
        self.lock = threading.Lock()
        self.born = self.used = time.monotonic()
        self.busy = self.unknown = 0

    # ── where ──────────────────────────────────────────────────────────────────

    def destination(self, url: str, timeout: float):
        """The hook's cfg for `url`, or None when this user never named it."""
        hook = self.hook
        conf, _ = hook._hook_conf()
        standard = hook.urllib.parse.urlsplit(hook.DEFAULT_DOOR_URL).path
        named = conf.get("door_url").strip() if isinstance(conf.get("door_url"), str) else ""
        parts = hook.urllib.parse.urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            return None
        own = hook.urllib.parse.urlsplit(named) if named else None
        same = own and (own.scheme, own.hostname, own.port, own.path) == (
            parts.scheme, parts.hostname, parts.port, parts.path)
        if not same and not (hook._ours(url) and parts.path == standard):
            return None
        proxy = None
        if conf.get("proxy") is not None and parts.hostname not in hook.LOOPBACK:
            proxy = hook._proxy(conf["proxy"])
            if proxy is None:
                return None
        return {"scheme": "https", "host": parts.hostname, "port": parts.port, "proxy": proxy,
                "path": (parts.path or "/") + ("?" + parts.query if parts.query else ""), "timeout": timeout}

    # ── connections ────────────────────────────────────────────────────────────

    @staticmethod
    def _name(cfg: dict):
        return cfg["host"], cfg["port"], json.dumps(cfg["proxy"], sort_keys=True)

    def take(self, cfg: dict, timeout: float):
        """A connection that is open now: a kept one that still answers, or a new one."""
        while True:
            with self.lock:
                kept = self.kept.get(self._name(cfg), [])
                if not kept:
                    break
                conn, since, wall = kept.pop()
            # both clocks: the monotonic one stands still while a laptop sleeps
            idle = max(time.monotonic() - since, time.time() - wall)
            # anything to read on an idle connection is the server ending it
            if idle < REUSE_S and conn.sock and not select.select([conn.sock], [], [], 0)[0]:
                if idle < FRESH_S or self.answers(conn, cfg):
                    return conn
                conn.close()
                self.forget()  # the rest went the same way; trying each would use up the call's time
                break
            conn.close()
        conn = self.hook._connected(cfg, timeout, self.tls)
        if conn.sock is None:
            conn.connect()
        return conn

    @staticmethod
    def answers(conn, cfg: dict) -> bool:
        """Whether the server still answers on `conn`: a request with no token that changes nothing."""
        try:
            conn.sock.settimeout(PROBE_S)
            conn.request("OPTIONS", cfg["path"])
            resp = conn.getresponse()
            resp.read()
            return not resp.will_close
        except Exception:  # noqa: BLE001 - dead
            return False

    def give(self, cfg: dict, conn) -> None:
        with self.lock:
            kept = self.kept.setdefault(self._name(cfg), [])
            kept.append((conn, time.monotonic(), time.time()))
            while len(kept) > KEPT_MAX:
                kept.pop(0)[0].close()

    def forget(self) -> None:
        """One connection failed: the others went the same way through the same network."""
        with self.lock:
            for kept in self.kept.values():
                for conn, _, _ in kept:
                    conn.close()
            self.kept.clear()

    # ── one call ───────────────────────────────────────────────────────────────

    def proven(self, sock) -> bool:
        """Both sides show they hold the secret."""
        hook = self.hook
        deadline = time.monotonic() + GREET_S
        nonce = hook._read_exact(sock, 16, deadline)
        mine = os.urandom(16)
        sock.sendall(hook._hold_proof(self.key, b"resident", nonce) + mine)
        said = hook._read_exact(sock, 32, deadline)
        return hmac.compare_digest(said, hook._hold_proof(self.key, b"caller", mine))

    def carry(self, sock) -> None:
        hook = self.hook
        deadline = time.monotonic() + 5.0
        size = int.from_bytes(hook._read_exact(sock, 4, deadline), "big")
        if size > REQUEST_MAX:
            return
        asked = json.loads(hook._read_exact(sock, size, deadline))
        timeout = min(max(float(asked["timeout"]), 0.05), hook.TIMEOUT_RANGE_S[1])
        ends = time.monotonic() + timeout
        cfg = self.destination(asked["url"], timeout)
        if cfg is None:
            sock.sendall(b"U")
            return
        try:
            conn = self.take(cfg, timeout)
        except Exception:  # noqa: BLE001 - nothing has left: the caller sends it, and says why
            self.forget()
            sock.sendall(b"U")
            return
        # Ready. Nothing is sent until the caller says go: one that gave up in the meantime (a slow
        # network) has refused or decided already, and its request must not arrive after that.
        sock.sendall(b"S")
        try:
            go = hook._read_exact(sock, 1, ends) == b"G"
        except OSError:
            go = False
        if not go:
            self.give(cfg, conn)
            return
        try:
            conn.sock.settimeout(max(ends - time.monotonic(), 0.05))
            conn.request("POST", cfg["path"], body=asked["body"].encode("utf-8"),
                         headers=hook._headers(asked["token"]))
            resp = conn.getresponse()
            status, body = resp.status, resp.read(hook.MAX_BODY)
        except Exception:  # noqa: BLE001
            conn.close()
            self.forget()
            sock.sendall(b"E")
            return
        if resp.will_close or not resp.isclosed():
            conn.close()
        else:
            self.give(cfg, conn)
        sock.settimeout(timeout)
        sock.sendall(b"R" + status.to_bytes(2, "big") + len(body).to_bytes(4, "big") + body)

    def serve_one(self, sock) -> None:
        with sock:
            carried = False
            try:
                sock.settimeout(GREET_S)
                proven = self.proven(sock)
                with self.lock:
                    carried = proven and self.busy < BUSY_MAX
                    self.busy += carried
                if carried:
                    sock.settimeout(5.0)
                    self.carry(sock)
            except Exception:  # noqa: BLE001, S110 - the caller sees the close and goes its own way
                pass
            finally:
                with self.lock:
                    self.unknown -= 1
                    if carried:
                        self.busy -= 1
                        self.used = time.monotonic()

    # ── its own life ───────────────────────────────────────────────────────────

    def replaced(self) -> bool:
        said = self.hook._read_json(self.state)
        if not isinstance(said, dict) or said.get("pid") != os.getpid():
            return True
        try:
            return self.hook._hold_version() != self.version
        except OSError:
            return True

    def serve(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(64)
            server.settimeout(TICK_S)
            self.hook._write_private(self.state, json.dumps(
                {"port": server.getsockname()[1], "key": self.key.hex(), "version": self.version, "pid": os.getpid()}))
            self.accept(server)
        # no new caller from here; those being carried are finished first
        end = time.monotonic() + self.hook.TIMEOUT_RANGE_S[1] + 2
        while self.busy and time.monotonic() < end:
            time.sleep(0.05)

    def accept(self, server) -> None:
        """Take callers until this one's time is over."""
        ticked = time.monotonic()
        while True:
            try:
                sock, _ = server.accept()
            except socket.timeout:  # noqa: UP041 - not TimeoutError before Python 3.10
                sock = None
            if sock is not None:
                self.admit(sock)
            now = time.monotonic()
            if now - ticked < TICK_S:
                continue
            ticked = now
            with self.lock:
                over = not self.busy and (now - self.used > IDLE_EXIT_S or now - self.born > MAX_AGE_S)
            if over or self.replaced():
                return

    def admit(self, sock) -> None:
        with self.lock:
            full = self.unknown >= UNKNOWN_MAX
            self.unknown += not full
        if full:
            sock.close()
            return
        threading.Thread(target=self.serve_one, args=(sock,), daemon=True).start()


def main(argv: list) -> int:
    if len(argv) != 2:
        sys.stderr.write("usage: elvar_hook_hold.py <state file>\n")
        return 2
    Resident(_load_hook(), argv[1]).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
