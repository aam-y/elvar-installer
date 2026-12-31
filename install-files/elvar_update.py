#!/usr/bin/env python3
"""elvar_update: bring what the installer put on this computer up to date, and nothing Elvar did not sign.

    elvar update [--check]      python3 -I elvar_update.py update [--check] [--shell <PowerShell>]
    elvar updates [on|ask|off]  python3 -I elvar_update.py updates [on|ask|off]
    the computer's own timer    python3 -I elvar_update.py auto
    elvar status                its line on the version: python3 -I elvar_update.py status
    the installer, before it writes anything    python3 -I -B elvar_update.py install: 5 when this version was withdrawn

Two keys, two roles, as for the desktop app (mantle/desktop/core/src/update.rs, whose order of checks this keeps). The
ROOT key is in update_trust.json, beside this file: it signs which everyday keys count, how many of them must have signed
a list, which versions no longer do, and where lists are served from then on. Everyday keys sign the list: one version,
and each of its files by size and SHA-256. Both are in one file, `hook.json`, beside each address that the last key set
named and each that update_trust.json names. All are asked at the same time, and of what is good the word signed last
counts: an address in other hands could go on serving an earlier one.

    {"keys": <sealed>, "list": <sealed>}     a sealed text is {"signed": "<text>", "signatures": ["<base64url>", ...]}
    keys  {"ctx", "epoch", "expires", "keys": ["<point>"], "needs", "lists": ["<address>"], "minimum": {"hook"},
           "withdrawn_hook": ["<version>"]}
    list  {"ctx", "version", "expires", "commit", "files": {"<name>": {"size", "sha256"}}, "wide"}

Every file is fetched before ~/.elvar/lib/elvar is replaced, in one step; update_trust.json is carried over. Then the new
CLI brings the agent tools up to date (`elvar setup --refresh`, which every later version must keep). If any of it fails,
what was here is put back; what a run that was killed left undone, the next one does. One runs at a time. ~/.elvar/update.json
keeps the number and the addresses of the highest key set followed, and what the last look found.

Where the script is wired and there is a root key, elvar_timer.py gives this account a timer that runs `auto` every six
hours: what the person chose with `elvar updates` decides whether it updates (on, the default), only looks (ask; `elvar status` and
the next session say a version is waiting) or does nothing (off). It writes what it did to ~/.elvar/update.log.

A bad version must not reach every computer in one night, so the timer takes a new one in two steps: a computer whose
hook.conf says `"early": true` (Elvar's own) at once, every other one from the list's `wide` on, spread over a day, or once it has been behind seven days. Three
things wait for nothing: a person's own `elvar update`, a computer whose version was withdrawn, and a list with no `wide`.

Exit codes: 0 done, or nothing newer; 1 refused or failed, nothing changed; 3 updates are not
on yet; 5, from `install` alone, this version was withdrawn. Stdlib only, Python 3.9 or later.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib

LIB = os.path.dirname(os.path.abspath(__file__))
WINDOWS = os.name == "nt"
CLI = "elvar.ps1" if WINDOWS else "elvar"
TRUST, KEPT = "update_trust.json", "update.json"
HOOK = "elvar_agent_hook.py"
RUN = "elvar_agent_hook.py_run.py"  # what the agent tool runs; it loads HOOK from beside itself
HOLD = "elvar_hook_hold.py"  # keeps HOOK's connection open between calls
# Beside LIB, so that each is moved in one step: what is being fetched, and what was here until an update has ended.
NEXT, OLD = LIB + ".next", LIB + ".old"
CTX, KEYS_CTX = "elvar-hook/1", "elvar-keys/1"
# set by the timer's own run (elvar_timer.py), which has no window: what it starts writes where it writes, and opens none
UNATTENDED = False
# Lists are signed for 14 days, and a computer's clock may be a day behind. A constant here, so that a stolen everyday
# key cannot sign one that holds a computer back for longer.
MOST_AHEAD_S = 15 * 24 * 60 * 60
# A key set is signed anew every week, for less than this, and its number goes up by little. So one that a thief signed
# runs out by itself, and leaves numbers above it for the set that takes over.
MOST_KEYS_AHEAD_S, MOST_STEP = 45 * 24 * 60 * 60, 100
# How long a list is signed for (mantle/desktop/signing/publish.sh, DAYS), so when it was signed: its end less this.
LISTED_S = 14 * 24 * 60 * 60
# A `wide` later than this after the signing is not heeded, and no computer waits longer after it first saw a version, however
# often it is signed anew: a stolen everyday key cannot hold a mend back. Then up to SPREAD_S, so that not all come at once.
MOST_WAIT_S, SPREAD_S = 48 * 60 * 60, 24 * 60 * 60
# Each new version starts that wait anew, so releases that follow each other closely would hold a computer back for ever.
# One that has been behind this long, through however many versions, takes what is named, whatever its `wide`.
BEHIND_S = 7 * 24 * 60 * 60
MAX_SIGNATURES, MAX_FILES = 8, 40
MAX_LIST, MAX_BYTES = 64 * 1024, 8 * 1024 * 1024
TIMEOUT_S = 30
# For all the lists of one round together, while a person waits. There are two rounds at most.
LISTS_S = 15
ROUNDS = 2
INSTALL_S = 5  # for all rounds together, while an install waits
# In a key set or in update_trust.json, and in one look.
MAX_ADDRESSES, MOST_ASKED = 4, 8
# One plain form, which every program that reads a key set holds it to (mantle/desktop/core/tests/addresses.json): a set
# that one of them took and another refused would leave computers behind. Then a proof's own server, on this computer.
_LABEL = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?"
ADDRESS = re.compile(r"(https://%s(\.%s)+|http://127\.0\.0\.1:[0-9]{1,5})(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*/updates\.json"
                     % (_LABEL, _LABEL))
# On Windows a mode of 0700 gives a folder rights of its own: with any other it takes its parent's, which are private.
FOLDER = 0o777 if WINDOWS else 0o700
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*")  # get.sh's SHAPE
INSTALL = "irm https://get.elvarsystems.co.uk/install.ps1 | iex" if WINDOWS else \
    "curl -fsSL https://get.elvarsystems.co.uk | sh"
OUT_OF_DATE = "the list of versions is out of date. Check this computer's date and time"
REPLACED = "the keys that signed the update have been replaced since"
WITHDRAWN = 5  # an exit code of its own: whatever else goes wrong stops no install


class Refused(Exception):
    """Why there is no update, in the person's words."""


class Unreachable(Refused):
    """No answer: another address may still give one."""


class Broken(Exception):
    """What was here could not be put back."""


# -- P-256, for checking alone: everything here is public, so how long it takes tells nobody anything --

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _add(a, b):
    """The sum of two points of the curve; None is the point at infinity."""
    if a is None or b is None:
        return a or b
    if a[0] != b[0]:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    elif (a[1] + b[1]) % P:
        slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P)
    else:
        return None
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def _times(k, point):
    out = None
    while k:
        if k & 1:
            out = _add(out, point)
        point, k = _add(point, point), k >> 1
    return out


def _raw(text, size):
    """Base64url with no padding, in the one form its bytes have. ValueError otherwise."""
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if len(raw) != size or base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != text:
        raise ValueError("not %d bytes in base64url" % size)
    return raw


def point(text):
    """A public key: an uncompressed point of the curve, and no other form, so that two texts are never one key."""
    raw = _raw(text, 65)
    x, y = int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big")
    if raw[0] != 4 or x >= P or y >= P or (y * y - x * x * x + 3 * x - B) % P:
        raise ValueError("not a point of the curve")
    return x, y


def _numbers(signature):
    """r and s, 32 bytes each. ValueError when no key could have made them."""
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if len(signature) != 64 or not (1 <= r < N and 1 <= s < N):
        raise ValueError("not a signature")
    return r, s


def is_by(key, signed, signature):
    """Whether `key`, a point, made this signature of these bytes."""
    try:
        r, s = _numbers(signature)
    except ValueError:
        return False
    said, w = int.from_bytes(hashlib.sha256(signed).digest(), "big"), pow(s, -1, N)
    at = _add(_times(said * w % N, G), _times(r * w % N, key))
    return at is not None and at[0] % N == r


# -- which lists are followed --

def _number(value):
    if type(value) is not int or not 0 <= value < 2**64:  # True is an int too
        raise ValueError("not a whole number")
    return value


def version(text):
    """Three plain numbers and nothing else, so that newer has one meaning."""
    if not re.fullmatch(r"(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}", text):
        raise ValueError("not a version")
    return tuple(map(int, text.split(".")))


def _opened(sealed, ctx, keys, needs):
    """What at least `needs` of `keys`, which are all different, signed. Nothing in it is read before that."""
    try:
        signed, signatures = sealed["signed"].encode("utf-8"), sealed["signatures"]
        if type(signatures) is not list or len(signatures) > MAX_SIGNATURES:
            raise ValueError("no list of signatures, or a long one")
        signatures = [_raw(each, 64) for each in signatures]
        for each in signatures:  # one that is none refuses the text, whatever the others are, as update.rs does
            _numbers(each)
        # keys are counted, not signatures: one key can sign a text many times, each time differently
        if sum(any(is_by(key, signed, each) for each in signatures) for key in keys) < needs:
            raise ValueError("too few signatures")
    except (LookupError, TypeError, ValueError, AttributeError) as e:
        raise Refused("the update is not one that Elvar signed") from e
    said = json.loads(signed)
    if said["ctx"] != ctx:
        raise ValueError("signed for something else")
    return said


def _files(named):
    """{name: (size, SHA-256)}. ValueError when a name leads out of the folder, or is one that stays on this computer."""
    out = {name: (_number(file["size"]), file["sha256"]) for name, file in named.items()}
    for name, (_, sha) in out.items():
        if not NAME.fullmatch(name) or ".." in name or name.lower() in (TRUST, KEPT):
            raise ValueError("a file's name")
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("a file's SHA-256")
    if len(out) > MAX_FILES or sum(size for size, _ in out.values()) > MAX_BYTES:
        raise ValueError("too much")
    if CLI not in out or os.path.basename(__file__) not in out:
        raise ValueError("not all of it")
    return out


def addresses(said):
    """One or a few, all different, and each in the one form. ValueError otherwise."""
    if type(said) is not list or not 1 <= len(said) <= MAX_ADDRESSES or len(set(said)) != len(said) \
            or not all(map(ADDRESS.fullmatch, said)):
        raise ValueError("the addresses")
    return said


@contextlib.contextmanager
def _reading():
    try:
        yield
    except (LookupError, TypeError, ValueError, AttributeError, RecursionError) as e:
        raise Refused("the list of versions cannot be read") from e


def learn(text, root, now, followed):
    """(its keys, how many must sign, the lowest version, those withdrawn, the list beside it, which nobody has judged):
    the key set in `text`, an answer. `root` is a point. `followed` is {"epoch", "lists"} of the last key set followed, and
    of this one from here on, whatever the list is worth: an address that was left behind has one that ran out within two
    weeks, and a computer that was off for longer must still hear where to ask. Raises Refused, whatever `text` is."""
    with _reading():
        answer = json.loads(text)
        keys = _opened(answer.get("keys"), KEYS_CTX, [root], 1)
        if _number(keys["epoch"]) < followed["epoch"]:
            raise Refused(REPLACED)
        if not now < _number(keys["expires"]) <= now + MOST_KEYS_AHEAD_S:
            raise Refused(OUT_OF_DATE)
        if keys["epoch"] - followed["epoch"] > MOST_STEP:
            raise ValueError("a number too far ahead")
        if not (isinstance(keys["keys"], list) and isinstance(keys["withdrawn_hook"], list)):
            raise ValueError("not a list")
        points = [point(key) for key in keys["keys"]]
        # the root signs no list, whatever a key set says, and a key named twice would count twice
        if root in points or len(set(points)) != len(points) or not 1 <= _number(keys["needs"]) <= len(points):
            raise ValueError("the keys")
        minimum, withdrawn = version(keys["minimum"]["hook"]), [version(v) for v in keys["withdrawn_hook"]]
        lists = addresses(keys["lists"])
        if keys["epoch"] > followed["epoch"] or not followed["lists"]:
            followed.update(epoch=keys["epoch"], lists=lists)
        elif lists != followed["lists"]:  # two sets with one number: an address that was left could come back
            raise Refused(REPLACED)
        return points, keys["needs"], minimum, withdrawn, answer.get("list")


def judge(text, root, running, now, followed):
    """(when the list ends, the version it names, its files when it is offered to `running`, else None, from when a timer
    may take it: 0, at once). `root`, `followed` and what it raises are as in `learn`."""
    points, needs, minimum, withdrawn, sealed = learn(text, root, now, followed)
    with _reading():
        said = _opened(sealed, CTX, points, needs)
        if not now < _number(said["expires"]) <= now + MOST_AHEAD_S:
            raise Refused(OUT_OF_DATE)
        named, has, files = version(said["version"]), version(running), _files(said["files"])
        wide = _number(said.get("wide", 0))
        out = [v < minimum or v in withdrawn for v in (named, has)]
        # one goes back to an earlier version only from one that was withdrawn
        offered = not out[0] and (named > has or (named != has and out[1]))
        if out[1] and not offered:  # not "the newest": another address may name one that is still good
            raise Refused("this version has been withdrawn, and there is no other yet")
        if out[1] or wide > said["expires"] - LISTED_S + MOST_WAIT_S:
            wide = 0
        return said["expires"], said["version"], files if offered else None, wide


# -- this computer --

def _beside(name):
    """A module from this file's own folder, by path: `-I` keeps every folder off the import path."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(LIB, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def own_version(folder):
    """What the CLI in `folder` says of itself."""
    with open(os.path.join(folder, CLI), encoding="utf-8") as f:
        found = re.search(r"(?mi)^\$?VERSION ?= ?'?([0-9.]+)'?$", f.read())
    if not found:
        raise ValueError("the CLI names no version")
    return found.group(1)


def trust():
    """(the addresses, the root key or None while there is none, the earliest key set to follow)."""
    try:
        with open(os.path.join(LIB, TRUST), encoding="utf-8") as f:
            said = json.load(f)
        return addresses(said["lists"]), said["root"] and point(said["root"]), _number(said["epoch"])
    except (OSError, LookupError, TypeError, ValueError, AttributeError) as e:
        raise Refused("%s cannot be read. Run the installer again: %s" % (os.path.join(LIB, TRUST), INSTALL)) from e


def _home(*parts):
    return os.path.join(os.path.expanduser("~"), ".elvar", *parts)


def kept():
    try:
        with open(_home(KEPT), encoding="utf-8") as f:
            said = json.load(f)
        _number(said["epoch"])
        return said
    except (OSError, LookupError, TypeError, ValueError):
        return {"epoch": 0}


def last_followed(epoch):
    """What `learn` takes: the number and the addresses kept, while update_trust.json's `epoch` is not a later one."""
    said = kept()
    if said["epoch"] < epoch:
        return {"epoch": epoch, "lists": []}
    try:
        return {"epoch": said["epoch"], "lists": addresses(said.get("lists"))}
    except (TypeError, ValueError):
        return {"epoch": said["epoch"], "lists": []}  # those in update_trust.json are still asked


def keep(**said):
    _write(_home(KEPT + ".tmp.%d" % os.getpid()), (json.dumps(dict(kept(), **said)) + "\n").encode("utf-8"), _home(KEPT))


def _write(path, data, to=None, mode=0o600):
    """A new file, never through a link or over another; then moved to `to`, when `path` is this process's own."""
    if to:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)  # left by one that was killed, under the same number
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if to:
            os.replace(path, to)
    except BaseException:
        if to:
            with contextlib.suppress(OSError):
                os.unlink(path)
        raise


def _gone(folder):
    """No folder there, nor a link to one; what a link leads to is not this program's."""
    with contextlib.suppress(OSError):
        if os.path.islink(folder):
            os.unlink(folder)
        else:
            shutil.rmtree(folder)


@contextlib.contextmanager
def alone():
    """One update at a time. The system lets go of the lock when this process ends, however it ends."""
    fd = os.open(_home("update.lock"), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            if WINDOWS:
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, PermissionError) as e:
            raise Refused("another update is running. Wait until it ends") from e
        yield
    finally:
        os.close(fd)


class Web:
    """The way out that the hook and the MCP bridge take: hook.conf's proxy or none, never one from the environment, this
    computer's own certificate store, and no redirect followed. `installing`: where hook.conf names no proxy, the
    environment's, as get.sh took. What is asked is public and what is answered is signed."""

    def __init__(self, installing=False):
        self._bridge = _beside("elvar_mcp_bridge")
        via, problem = self._bridge.proxy()
        if problem:
            raise Refused(problem)
        self._opener = urllib.request.build_opener(
            self._bridge._NoRedirect, urllib.request.HTTPSHandler(context=self._bridge._hook()._tls_context()),
            *([] if installing and not via else [urllib.request.ProxyHandler({})]),
            *([self._bridge._Through(via)] if via else []))

    def get(self, address, most, timeout=TIMEOUT_S):
        """At most one byte more than `most`, which is enough to know. Unreachable when it broke off."""
        if not self._bridge._usable(address):
            raise Refused("%s is not an https address" % address)
        try:
            ask = urllib.request.Request(address, headers={"User-Agent": "elvar-update/1"})  # noqa: S310 _usable, above
            with self._opener.open(ask, timeout=timeout) as answer:
                data = answer.read(most + 1)
                if len(data) <= most and answer.length:  # http.client does not say so itself
                    raise Unreachable("%s did not arrive whole" % address)
                return data
        except (OSError, ValueError, http.client.HTTPException) as e:
            # nobody signed what a server or a proxy says went wrong: none of its control characters reach the terminal
            why = "HTTP %d" % e.code if isinstance(e, urllib.error.HTTPError) else getattr(e, "reason", None) or e
            raise Unreachable("%s could not be reached (%s)" % (address, re.sub(r"[^ -~]", "?", str(why))[:200])) from e


def _beside_list(address, name):
    return "%s/%s" % (address.rpartition("/")[0], name)


def ask(web, asked, wait=LISTS_S):
    """{address: its answer, or the Refused that says why there is none}. All at the same time, so that one that is dead
    costs no more than the slowest that is not; on threads, because no timeout of a socket's bounds the whole answer."""
    heard, until = queue.SimpleQueue(), time.monotonic() + wait

    def one(address):
        try:
            text = web.get(_beside_list(address, "hook.json"), MAX_LIST, wait)
            heard.put((address, text if len(text) <= MAX_LIST else Refused("the list of versions cannot be read")))
        except Exception as e:  # noqa: BLE001 - whatever it is, it is said below in one line, and costs nobody the whole wait
            heard.put((address, e if isinstance(e, Refused) else Unreachable("%s could not be asked (%s)" % (address, type(e).__name__))))

    for address in asked:
        threading.Thread(target=one, args=(address,), daemon=True).start()
    said = {address: Unreachable("%s did not answer in time" % address) for address in asked}
    with contextlib.suppress(queue.Empty):
        for _ in asked:
            address, answer = heard.get(timeout=max(0, until - time.monotonic()))
            said[address] = answer
    return said


def hear(web, lists, root, followed, most=ROUNDS * LISTS_S):
    """{address: its answer, or the Refused that says why there is none}. `followed` is as in `learn`: from here on, of the
    highest key set of them all. It takes `most` seconds at the most."""
    said, until = {}, time.monotonic() + most
    for _ in range(ROUNDS):  # an answer may bring other addresses, which are asked too
        new = [a for a in dict.fromkeys(followed["lists"] + lists) if a not in said][:MOST_ASKED - len(said)]
        said.update(ask(web, new, max(0.1, min(LISTS_S, until - time.monotonic()))))
        for address in new:
            if not isinstance(said[address], Refused):
                with contextlib.suppress(Refused):  # why is said below
                    learn(said[address], root, time.time(), followed)
    return said


def _read(answer, how, *args):
    """how(answer, *args), or the Refused that says why not, which `answer` may be already."""
    if isinstance(answer, Refused):
        return answer
    try:
        return how(answer, *args)
    except Refused as e:
        return e


def _why(refusals):
    """The one to say: a refusal rather than that another address did not answer."""
    return next((e for e in refusals if not isinstance(e, Unreachable)), refusals[0])


def look(web, lists, root, running, followed):
    """(the addresses that answered, that of the list signed last first; the version it names; its files or None; its
    `wide`, as `judge` says it). `followed` is as in `learn`, and is to be kept also when this raises."""
    said = hear(web, lists, root, followed)
    # only now, when the highest key set of them all is known
    read = {address: _read(answer, judge, root, running, time.time(), followed) for address, answer in said.items()}
    good = {address: judged for address, judged in read.items() if not isinstance(judged, Refused)}
    if not good:
        raise _why(list(read.values()))
    # every list is signed for as long as any other, so the one that ends last was signed last
    best = max(good, key=lambda address: good[address][0])
    answered = [a for a, answer in said.items() if a != best and not isinstance(answer, Refused)]
    return [best, *answered], good[best][1], good[best][2], good[best][3]


def later(named, running, wide, now):
    """Until when the timer of a computer that is not early leaves the version `named` alone: 0, not at all."""
    if not wide or _beside("elvar_mcp_bridge")._hook_conf()[0].get("early") is True:
        return 0
    seen = kept().get("seen")
    if not (isinstance(seen, list) and len(seen) == 2 and seen[0] == named and type(seen[1]) is int and seen[1] <= now):
        seen = [named, now]
        keep(seen=seen)
    behind = kept().get("behind")  # since when the version here has not been the newest
    if not (isinstance(behind, list) and len(behind) == 2 and behind[0] == running and type(behind[1]) is int and behind[1] <= now):
        behind = [running, now]
        keep(behind=behind)
    spread = zlib.crc32(("%s %s %s" % (socket.gethostname(), _home(), named)).encode()) % SPREAD_S
    until = min(min(wide, seen[1] + MOST_WAIT_S) + spread, behind[1] + BEHIND_S)
    return until if until > now else 0


def fetch(web, lists, named, files, into):
    """Every file, whole and as the list names it, in the new folder `into`."""
    with open(os.path.join(LIB, TRUST), "rb") as f:
        _write(os.path.join(into, TRUST), f.read())  # first: no file is written over it, however its name is spelt
    for name, (size, sha) in files.items():
        for address in lists:
            try:
                data = web.get(_beside_list(address, "hook/%s/%s" % (named, name)), size)
                if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
                    raise Refused("%s is not the file that Elvar signed" % name)
                break
            except Refused as e:
                why = e
        else:
            raise why
        path = os.path.join(into, *name.split("/"))
        os.makedirs(os.path.dirname(path), FOLDER, exist_ok=True)
        _write(path, data)
    if own_version(into) != named:
        raise Refused("the files are of another version")


def setup(shell, quiet=False):
    """The installed CLI's own `setup --refresh`: its exit code."""
    cli = _home("bin", CLI)
    argv = [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", cli, "setup", "-Refresh"] if WINDOWS else \
        ["sh", cli, "setup", "--refresh"]
    if UNATTENDED:  # a timer has not the person's PATH: its own interpreter, never whatever `python3` is there
        python = os.path.join(os.path.dirname(sys.executable), "python.exe") if WINDOWS else sys.executable
        argv += ["-Python" if WINDOWS else "--python", python]
    sys.stdout.flush()
    to = {}
    if UNATTENDED:
        to = {"stdout": sys.stdout, "stderr": sys.stdout, "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    if quiet:
        to.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.run(argv, stdin=subprocess.DEVNULL, check=False, **to).returncode


def _put(name, data=None):
    """~/.elvar/bin's copy of a file in LIB, or of `data`."""
    if data is None:
        with open(os.path.join(LIB, name), "rb") as f:
            data = f.read()
    _write(_home("bin", "%s.tmp.%d" % (name, os.getpid())), data, _home("bin", name), 0o700 if name == CLI else 0o644)


def settle(shell):
    """What is in LIB put to use: the CLI, and by its setup the agent tools. Setup's exit code."""
    _put(CLI)
    _gone(_home("bin", "__pycache__"))  # compiled files nobody signed are never carried over
    code = setup(shell)
    # install.sh put a copy of the hook there. The new setup replaced it only if Claude Code's settings are the script's alone
    if not code and os.path.isfile(_home("bin", HOOK)):
        _put(HOOK)
        for part in (RUN, HOLD):
            if os.path.isfile(os.path.join(LIB, part)):
                _put(part)
    return code


def _unsettled(code):
    return Refused("Elvar did not hear this computer. What to do is above; then run: elvar update" if code == 4 else
                   "the new version could not finish setting up")


def _undisturbed():
    """From here on this process ends by itself: stopped half way, it would leave a mix of two versions."""
    for ends in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", None), getattr(signal, "SIGBREAK", None)):
        if ends:
            signal.signal(ends, signal.SIG_IGN)


def _in_use():
    """{name: bytes} of the CLI and the hook's files in ~/.elvar/bin."""
    held = {}
    for name in (CLI, HOOK, RUN, HOLD):
        if os.path.isfile(_home("bin", name)):
            with open(_home("bin", name), "rb") as f:
                held[name] = f.read()
    return held


def _put_back(before):
    """OLD and what was in ~/.elvar/bin, where they were."""
    try:
        if os.path.isdir(LIB):
            os.rename(LIB, NEXT)
        os.rename(OLD, LIB)
        for name, data in before.items():
            _put(name, data)
    except OSError as e:
        raise Broken(str(e)) from e


def swap(shell):
    """NEXT in place of LIB, and put to use; all of it as it was when anything fails."""
    code, before = None, _in_use()
    _gone(OLD)
    if os.path.lexists(OLD):  # some of it is in use, and below it would be taken for what was here
        raise Refused("Close your agent tools and try again" if WINDOWS else "%s could not be deleted" % OLD)
    try:
        try:
            os.rename(LIB, OLD)
        except OSError as e:
            raise Refused("Close your agent tools and try again" if WINDOWS else
                          "%s could not be moved (%s)" % (LIB, e.strerror)) from e
        # A version from before the launcher has none, and sessions already open still run it: it stays.
        if os.path.isfile(os.path.join(OLD, RUN)) and not os.path.lexists(os.path.join(NEXT, RUN)):
            with open(os.path.join(OLD, RUN), "rb") as f:
                _write(os.path.join(NEXT, RUN), f.read())
        os.rename(NEXT, LIB)
        code = 1  # until it has ended well
        code = settle(shell)
        if code:
            raise _unsettled(code)
        _undisturbed()
    except BaseException:
        _undisturbed()
        if os.path.isdir(OLD):
            _put_back(before)
            if code not in (None, 4):  # 4: Elvar did not hear this computer, and no setting was touched
                setup(shell, quiet=True)
        raise
    _gone(OLD)


def update(check, shell):
    if not os.path.isdir(_home("lib", "elvar")) or not os.path.samefile(LIB, _home("lib", "elvar")):
        raise Refused("this is not the installed copy. Run: elvar update")
    script, app = _beside("elvar_wire").named()
    if not script:
        print("  The Elvar app keeps this computer's agent tools up to date. Nothing to do here." if app else
              "  No agent tool uses Elvar here yet, so there is nothing to update. To start: elvar connect")
        return 0
    lists, root, epoch = trust()
    if not root:
        print("  To bring Elvar up to date, run the install line again:\n    " + INSTALL)
        return 3
    if not WINDOWS and os.stat(LIB).st_uid != os.geteuid():
        raise Refused("%s belongs to another user. Run it as that user, without sudo" % LIB)
    with alone():
        return bring(check, shell, lists, root, epoch)


def bring(check, shell, lists, root, epoch):
    running, web, undone = own_version(LIB), Web(), 0
    if os.path.lexists(OLD) and not check:  # an update was killed after its files were in place, and before they were in use
        undone = settle(shell)
        if not undone:
            _gone(OLD)
    followed = last_followed(epoch)
    try:
        answered, named, files, wide = look(web, lists, root, running, followed)
    except Refused:
        keep(**followed, looked=int(time.time()))  # what the last good look found still stands
        raise
    now = int(time.time())
    keep(**followed, version=running, looked=now, heard=now, found=named if files else "newest")
    if not files:
        if undone:
            raise _unsettled(undone)
        keep(failing=None, behind=None)
        print("  Elvar %s is the newest version." % running)
        return 0
    if check:
        keep(failing=None)  # a good look: what failed before it no longer does
        print("  Elvar %s is available; this computer has %s. To update: elvar update" % (named, running))
        return 0
    until = later(named, running, wide, now) if UNATTENDED else 0
    if until:
        keep(failing=None)
        print("  Elvar %s is available; by itself this computer takes it from %s. To have it now: elvar update"
              % (named, time.strftime("%d %b %Y %H:%MZ", time.gmtime(until))))
        return 0
    if WINDOWS and not any(map(_beside("elvar_agent_hook")._windows_cut_off, (_home("lib"), _home()))):
        raise Refused("%s is open to others on this computer. Run the installer again: %s" % (_home("lib"), INSTALL))
    _gone(NEXT)
    try:
        os.mkdir(NEXT, FOLDER)  # a new one, or none: never one that somebody else put there
        fetch(web, answered, named, files, NEXT)
        swap(shell)
    finally:
        _gone(NEXT)
    with contextlib.suppress(OSError):  # it is done, whether or not that is written down
        keep(version=named, found="newest", failing=None, behind=None)
    print("  Elvar is up to date: %s, from %s." % (named, running))
    return 0


def withdrawn(running):
    """Whether Elvar withdrew the version `running`, or all below a later one. Raises Refused when no address proves either:
    the key set alone says it, whatever the list beside it is worth. Nothing is kept."""
    lists, root, epoch = trust()
    if not root:
        return False
    followed, refusals = last_followed(epoch), []
    for answer in hear(Web(installing=True), lists, root, followed, INSTALL_S).values():
        learned = _read(answer, learn, root, time.time(), followed)
        if not isinstance(learned, Refused):
            _, _, minimum, out, _ = learned
            return version(running) < minimum or version(running) in out
        refusals.append(learned)
    raise _why(refusals)


def install():
    """The installer's question, about the files it has fetched. Only a proven answer stops it: an address in other hands can
    always be silent, so to refuse what is not proven would protect nobody, and would stop every install when a list is late."""
    try:
        running = own_version(LIB)
        if withdrawn(running):
            print("\n  Elvar has withdrawn this version (%s), so it was not put to use here.\n"
                  "  Run the install line again later:\n    %s\n" % (running, INSTALL), file=sys.stderr)
            return WITHDRAWN
    except Exception as e:  # noqa: BLE001 - see above
        why = str(e) if isinstance(e, Refused) else type(e).__name__
        print("  Note       whether this version is still good could not be checked: %s" % why)
    return 0


def status():
    running, last = own_version(LIB), kept()
    line, found = "  Version    " + running, last.get("found")
    failed = "; the last check failed" if last.get("heard") and last.get("looked", 0) > last["heard"] else ""
    if trust()[1] and (last.get("version") != running or not last.get("heard")):
        line += ". To get the newest: elvar update"
    elif trust()[1] and found != "newest":
        line += ". %s is available%s. To update: elvar update" % (found, failed)
    elif trust()[1]:
        line += ", the newest on %s%s" % (time.strftime("%d %b %Y", time.localtime(last["heard"])), failed)
    if trust()[1]:
        line += "\n  " + _beside("elvar_timer").line(kept())
    print(line + "\n")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="elvar update")
    ap.add_argument("mode", choices=("update", "status", "install", "updates", "auto"))
    ap.add_argument("value", nargs="?", choices=("on", "ask", "off"), help="for updates")
    ap.add_argument("--check", action="store_true", help="say whether there is a newer version; change nothing")
    ap.add_argument("--shell", default="powershell", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    for ends in (signal.SIGTERM, getattr(signal, "SIGHUP", None)):  # a closed terminal, too, puts back what was here
        if ends:
            signal.signal(ends, lambda *_: sys.exit(1))
    try:
        if a.mode == "install":
            return install()
        if a.mode in ("updates", "auto"):  # the choice and the timer are elvar_timer.py's
            timer, here = _beside("elvar_timer"), sys.modules[__name__]
            return timer.updates(here, a.value) if a.mode == "updates" else timer.auto(here, a.shell)
        return status() if a.mode == "status" else update(a.check, a.shell)
    except KeyboardInterrupt:
        why = "it was stopped"
    except Broken as e:
        print("\n  The update did not finish (%s). Run the installer again:\n    %s\n" % (e, INSTALL), file=sys.stderr)
        return 1
    except (Refused, OSError, ValueError, TypeError, OverflowError) as e:
        why = str(e)
    if a.mode == "updates":
        print("\n  %s.\n" % why, file=sys.stderr)
        return 1
    print("\n  %s%s.\n" % ("" if a.mode == "status" else "Not updated, nothing changed: ", why), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
