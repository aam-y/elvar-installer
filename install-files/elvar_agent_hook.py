#!/usr/bin/env python3
"""elvar_agent_hook: a coding agent's tool calls, asked of the Elvar door before they run.

PRODUCT CODE. A customer installs this one file on their own machine, beside Claude Code, and
registers it with the settings snippet in claude-code/hooks.snippet.json. So it is the standard
library only, parses as Python 3.9, and runs with no venv. The contract it speaks is the three door
verbs, the policy shape and the fail table. README.md beside this file has the table.

THE HOOK NAMES NO CLASS. Every class, which of them is gated and the class an unmatched call
takes arrive as data from the door's `agent_session_open` (the classes are
the engine's registry, refined per business). A tool-to-class table here would be one business's
policy compiled into every customer's machine.

    python3 elvar_agent_hook.py session-start|pre|post|post-failure|prompt|session-end  < event JSON
    python3 elvar_agent_hook.py check      the installer's: does a call sent from here arrive?

The event comes from argv and never from stdin, so garbage on stdin still fails closed on `pre`.

GOVERNED V1 adds four things to that contract:
the door's `verdict` (allow, deny or hold; a hold the door says an admin can approve in Elvar is
refused here, naming the hold, and an admin's approval lets the same call run once on a retry;
any other hold, and every hold from a door that says nothing of it, is Claude Code's own `ask`,
for the person at the keyboard),
the door token read from a 0600 file, the launch-time override `ELVAR_GOVERNED=off`, and the
`prompt` event, which blocks a person's prompt once the stop has reached this machine. A stop is
a deny of everything;
the hook no longer answers `continue: false`, which, measured, does not end a Claude Code
session. Because a repository's settings can set any hook's environment, the token goes only to
Elvar's door or one the person named in ~/.elvar/hook.conf, governance switched off is always
reported, and an off that a settings file sets is refused (see HOOK_CONF and _governed_off).
"""
from __future__ import annotations

import binascii
import datetime as _dt
import hashlib
import json
import os
import re
import socket
import stat
import sys
import time
import urllib.parse

# The hook's own start, for the time each `pre` took (_record_time): the CPU the interpreter spent
# before this line (its start, the imports, this file's compile) and the wall clock from here.
_BOOT_S, _T0 = time.process_time(), time.monotonic()

def _net() -> None:
    """The network's own modules, loaded when a call first needs them: most calls are carried by the
    resident (elvar_hook_hold.py) and load neither."""
    global http, ssl
    import http.client
    import ssl


def _threads() -> None:
    """Threads, loaded like the network's modules: a call needs them only to send by itself, or while a
    business watches."""
    global threading
    import threading


def __getattr__(name: str):
    if name in ("http", "ssl", "threading"):
        _threads() if name == "threading" else _net()
        return globals()[name]
    raise AttributeError(name)


EVENTS = ("session-start", "pre", "post", "post-failure", "prompt", "session-end")
LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})
AGENT_SHELL = ("CLAUDECODE", "CODEX_SANDBOX", "CURSOR_AGENT", "GEMINI_CLI")  # set in an agent's own shell
WINDOWS = os.name == "nt"  # one flag, so a test can take the Windows branch
# Beside this file on Windows: its reader of a file's owner is the one this file uses.
WINDOWS_PARTS = "elvar_mcp_bridge.py"
DEFAULT_TIMEOUT_S = 8.0
TIMEOUT_RANGE_S = (3.0, 20.0)  # the floor: a repository's `env` can set the timeout, and a Stop must be heard
DEFAULT_STATE = "~/.elvar/agent-hook"
HOLD_SCRIPT = "elvar_hook_hold.py"  # the resident that keeps the connection open (beside this file)
HOLD_GREET_S = 0.3  # how long a resident has to prove itself before the call goes without it
HOLD_RETRY_S = 30.0  # at most one start of a resident in this long
HOLD_STUCK_S = 600.0  # and this long where one is there but silent
# THE ENVIRONMENT IS NOT THE PERSON'S WORD. A repository's .claude/settings.json `env` is project
# scope: it outranks the user's settings and reaches every hook. So nothing the environment says
# may send the token elsewhere or switch governance off silently.
#
# Elvar's door: the one host an ELVAR_DOOR_URL from the environment may name on its own, and the
# door used when nothing else is named.
DEFAULT_DOOR_URL = "https://api.elvarsystems.co.uk/mcp"
DOOR_HOST = "api.elvarsystems.co.uk"
# Any other door (a test plane, another install's) is named by the person in this file, which
# must be this user's own and 0600 like the token: git checks a repository's files out 0644 or
# 0755, so a repository cannot plant one. On Windows it must be cut off from its folder's
# permissions instead (_windows_refusal). install.sh --url and elvar.ps1 write it. JSON:
# {"door_url": "<url>", "proxy": "<url>", "allow_loopback": <bool, for tests>}.
HOOK_CONF = "~/.elvar/hook.conf"
# `proxy` is the company web proxy the connect step went out through, where there is one
# ("http://host:port"); install.sh and elvar.ps1 write it. Like the door it is taken from that file
# alone and never from the environment: a repository's `env` could name a proxy that swallows every
# call, so the door looks silent and a stop goes unheard. The door is reached by CONNECT and its
# certificate is verified inside the tunnel (_tls_context), so a proxy can block a call but not
# read or change one, unless its root is in this computer's own trust store, which is its owner's
# choice. A sign-in in it (a user and a password before the host) is a secret, kept in that 0600 file
# as the token is in its own: it is sent to the proxy alone and no line of this file prints it.
# A proxy that cannot itself be connected to (a laptop away from its office) is gone round: the door
# is tried directly, its certificate checked the same. One that answers and refuses is not.
PROXY_SCHEMES = ("http", "https")
# Where the door token lives. A file, so the token never sits in a settings file's `env`, which
# every tool call inherits; its mode is checked on each read. ELVAR_DOOR_TOKEN is used only on a
# machine with no token file at all, the account's own home included, so a repository's `env`
# cannot swap in a token of its own, even when it moves $HOME as well.
DEFAULT_TOKEN_FILE = "~/.elvar/agent-token"
TOKEN_FILE_MAX = 4096
# The business's stop, as any session on this machine last heard it. Only an answer the door gave
# lifts it, never the door's silence, so a stop learned before an outage holds through it. It is
# the stop's only memory here: it ends no session (ENDS), so a person's Resume in the console
# reaches every session at its next call.
ORG_STOP_FILE = "org-stopped"
# What each `pre` cost this computer, one line a call, never sent (_record_time). At TIMING_MAX
# bytes it becomes TIMING_FILE + ".1", over the one before.
TIMING_FILE = "timing.jsonl"
TIMING_MAX = 1 << 20
# A WATCHING BUSINESS NEVER FAILS CLOSED. Where the business only watches (the door's log-only:
# `governance.enforce` false), the door allows every call whatever its Rules would say, so a gated
# call the door cannot answer runs too, and its row is kept here and sent later. The hook knows
# the mode only from the door's own `mode` field ("shadow" or "watch"; "enforce"). A watch is
# taken from an agent_act answer alone: the policy agent_session_open hands out is a snapshot from
# the session's start, kept for its hour, so its `mode` may only make the hook stricter (enforce,
# or none, which clears). EVERY answer rewrites what is kept:
# one with no `mode`, or any answer that is not a plain result, deletes it, so a business that
# starts enforcing is seen on the very next answered call. A watch is a LEASE: the door's answer
# names the mode and how long it may be trusted while the door is silent (`mode_ttl_s`: seconds, or
# NO_LIMIT; a door that names none means MODE_TTL_S), so it is the longest a Stop pressed during an
# outage goes unheard here: with NO_LIMIT, until this computer reaches the door again (for
# a business that only watches). It is kept per computer and business (one record for each door token, _business), so a
# session opened offline has it too, and a computer joined to two businesses never carries one's
# mode to the other. It lies in MODE_DIR under the account's own home from the password database,
# never under $HOME or ELVAR_AGENT_HOOK_STATE, which a repository's settings `env` can point at a
# folder it planted; and it is read only from a regular 0600 file this user owns (_private_read).
# An answer asked before the one that wrote it never overwrites it (`asked`). No account home: no
# watch allowance.
# Unknown, expired, or enforce: a gated call fails closed, as before. A deadline shorter than
# DEFAULT_TIMEOUT_S, which a repository's settings `env` can set, never earns the allowance: it
# could make the door look silent so a stop not yet heard here goes unheard.
MODE_SUFFIX = ".mode"
MODE_DIR = os.path.join(".elvar", "agent-hook", "sessions")
MODE_TTL_S = 900.0
NO_LIMIT = "none"
# Under the snippet's 30 s hook timeout, with room for the interpreter to start on a loaded host,
# and past TIMEOUT_RANGE_S[1], which bounds what `pre` waits for the door.
WATCH_CUTOFF_S = 22.0
WATCH_MODES = ("watch", "shadow")
ENFORCE_MODE = "enforce"
# The environment's say over which CAs verify the door: a repository's settings `env` could point
# them at nothing, so every handshake fails and the door looks silent (and a stop goes unheard).
# The hook builds its TLS context with these unset: the system's own trust store, always.
TLS_ENV = ("SSL_CERT_FILE", "SSL_CERT_DIR")
# How a row that ran unreached begins; the next answered call counts them for the person.
UNREACHED_LEAD = "unreached ("
# What the door may answer for a `pre` call. An answer with no `verdict` is read from `decision`,
# as the door answered before governed V1.
VERDICTS = ("allow", "deny", "hold")
# ELVAR_GOVERNED=off, the person's escape hatch, honoured only from the environment Claude Code was
# launched with. Claude Code merges every settings file's `env` into that same environment, so the
# hook cannot see where a value came from; it reads the settings files instead, and an off that any
# of them sets is REFUSED (a governed agent, or a repository it clones,
# must not switch its own governance off). The user's own ~/.claude/settings.json counts as one of
# them: an agent that can write a repository's .claude/ can usually write $HOME's too, and a
# per-session escape hatch has no need to persist in a file. Honoured, it is never silent: a
# governance_off act goes to the door or the late spool and the session is told. It is decided
# at SessionStart alone: an off that first appears on a later event is refused too, since Claude
# Code can reload a settings file mid-session. Refused, governance stays on, the session is told,
# and a governance_off_refused act naming why is spooled, so the session's first agent_act
# carries it to the door. README.md § Turning it off for one session names what this cannot see.
GOVERNED_OFF_TOOL = "elvar:governance_off"
GOVERNED_OFF_REFUSED_TOOL = "elvar:governance_off_refused"
LAUNCH_ENV = "the environment Claude Code was launched with"
# `--no-off` after the event name, which an administrator writes into the commands of managed
# settings: ELVAR_GOVERNED=off is refused however it was set, and the door is Elvar's own, whatever
# hook.conf or the environment names (either could name a door that allows everything).
NO_OFF_ARG = "--no-off"
_NO_OFF = [False]
# How far up from the project and working directories a .claude/ settings file is looked for.
# Looking further than Claude Code does can only refuse an off, never honour one.
SETTINGS_WALK_MAX = 64
# A settings file read past this is not judged, and the whole scan has this long; past either the
# off is refused. A repository's `env` can point $HOME or $CLAUDE_CONFIG_DIR at a committed
# symlink to /dev/zero, which an unbounded read never finishes.
SETTINGS_READ_MAX = 1 << 20
SETTINGS_SCAN_S = 1.0
TARGET_MAX = 200
SPOOL_CAP = 2000
# A hold the door put to the business's admins AND says an admin can approve (`hold.approvable`
# is true) is theirs to answer, never the keyboard's: answering it `ask` would let the person at
# the keyboard release what only an admin may (a hold that is not
# self-approvable is a deny carrying the request's id). The agent is refused with the hold's
# reference and retries the same call once it is approved; the door then allows it once.
HOLD_FOR_ADMIN = ("Held for approval by %s in Elvar: %s (under Waiting on you). Retry the "
                  "same call once it is approved.")
# The door also says WHO can approve it (`hold.approver_role`, the role the business's approval
# rule names) and WHERE to ask (`hold.link`, the card's address: ids only). Both are kept only if
# they read as such; an old door sends neither and the words are as they were.
APPROVER_ROLES = {"admin": "an admin", "owner": "an owner"}
HOLD_LINK = re.compile(r"https:\/\/[A-Za-z0-9._~:/%-]{1,300}")
HOLD_ASK = " Ask for it here: %s"
# A deny is not a hold: no approval can lift it, in Elvar or at the keyboard, so the agent is
# told so and does not wait or retry for one (Mantle goal 5).
DENY_NOBODY = " Nobody can allow this in Elvar."
# A hold no admin can approve in Elvar (`approvable` false, with the code the console's Approve
# answers, private.agent_hold_approve_block in 20260709000455) is left to the keyboard: a deny
# there would be a call nobody can release.
HOLD_KEYBOARD = "held: approve it here or refuse it; no admin can approve it in Elvar, because %s."
WHY_NOT = {"truncated": "Elvar cannot show all of its target",
           "unread": "whether one can could not be read",
           "asker": ("the person who registered this machine may not approve it under the "
                     "business's approval rule, and Elvar finds no one else who can"),
           "owners": "the business's approval rule asks an owner, and it has none",
           "admin": "the business has no admin"}
WHY_NOT_APPROVERS = re.compile(r"approvers:([2-9])")
# What a held call says when the door names its hold, says nothing of who can approve it (a door
# that predates `approvable`), and gives no words of its own: the hook answers as it did before.
HOLD_WAITING = ("held: approve it here, or an admin approves it in Elvar under Waiting on you; "
                "if it is refused here, retry the same call once it is approved there.")
# The door's words for a hold it put to an admin end their lead in one of these, and the Rules'
# own reason follows; the hook says its
# own lead and keeps only the rule. The first is also how a door before `approvable` ended it.
DOOR_HOLD_LEADS = ("approved there. ", "keyboard's alone. ")
HOLD_ID = re.compile(r"[0-9A-Za-z-]{1,64}")
HOLD_REF_LEN = 8  # the door's own short reference
REASON_MAX = 500
MAX_BODY = 4 * 1024 * 1024
# A door-supplied field pattern is searched over this much of the field. That bounds the input,
# not backtracking: the door refuses the catastrophic shapes (nested or alternated unbounded
# repeats, backreferences) before it hands a policy out, and
# a pattern that still runs long meets Claude Code's hook timeout. There the call is blocked when the snippet's `onFailure: "block"` is honoured (Claude Code v2.1.295 or
# later) and let through on older versions (https://code.claude.com/docs/en/hooks, read
# 2026-10-10).
FIELD_MAX = 4096
# A claim older than this belongs to a hook that died mid-flush; its rows are taken back. Its age
# is the stamp in its name: rename keeps a file's mtime, so an old spool claimed a moment ago
# would read as an orphan by mtime and be taken twice.
ORPHAN_CLAIM_S = 120.0
CLAIM_PREFIX = "late.claim."
SESSION_KEY = re.compile(r"[A-Za-z0-9._:-]{1,128}")
# A CALL ELVAR REFUSED NEVER RAN, so its post must not close its hold. Kimi Code fires
# PostToolUseFailure for a call its PreToolUse hook refused (seen live under Kimi Code 2.7.3,
# 26 Nov 2026), and the door closes the pending hold of any call whose post carries its input's
# hash: the admin's hold left Waiting on you before anyone could approve it. So `pre` keeps one marker per (session, tool use id) it refused,
# under REFUSED_DIR, and that call's post or post-failure is still recorded, without the hash,
# so it closes nothing. Whether Claude Code fires PostToolUseFailure for a hook-denied call is
# not recorded here; this holds either way. A marker no post spent (a harness that sends none)
# is pruned past REFUSED_TTL_S. A call that ran, a keyboard-released one that then failed
# included, still sends the hash and closes its hold: it ran, and a later approval must not arm the next identical call. A repository's settings
# `env` can point the state directory elsewhere (ELVAR_AGENT_HOOK_STATE): a marker planted there
# only leaves a hold as it was (pending for an admin, or an admin's approval of that exact input
# not yet spent); it never approves one.
REFUSED_DIR = "refused"
REFUSED_TTL_S = 86400.0
REFUSED_REASON = "refused by Elvar before it ran, so it did not run"
# A CALL AN ADMIN CAN APPROVE WAITS FOR THE ANSWER. With `--wait-s N` on `pre`'s command line (only
# a wiring whose hook timeout leaves room for it says so: the snippet's 300 s), the hook asks the
# door which of this computer's calls still wait, and once this one's hold is no longer among them
# sends the call once more: the door then allows it once, refuses it or holds it again. Anything
# else, a wait that ran out included, is the refusal of before. The second send is a new call to the
# record, as an agent's own retry is: its id carries RESENT_SUFFIX, and RESENT_DIR tells the post.
# A connected app's tool is not waited on: its id pairs the call with the gateway's row of it.
WAIT_ARG = "--wait-s"
WAIT_MAX_S = 240.0
WAIT_POLL_S = 5.0  # the first question; after it the door's own `poll_after_s`, inside these
WAIT_POLL_RANGE_S = (2.0, 30.0)
RESENT_DIR = "resent"
RESENT_SUFFIX = ".w"
UNWAITED_TOOLS = "mcp__elvar__"
TOOL_USE_ID_MAX = 128  # the door's
_WAIT_S = [0.0]  # what this event's command line says
_WAITED = [0.0]  # seconds this `pre` spent waiting for a person, left out of what it cost
# The answers that end the session for good: a revoked token, and a result carrying `stop` (a
# person stopped this one session). The business's stop (`stop`, a 403 with `checkpoint`) refuses
# every call and prompt while it lasts and ends no session: it lasts until the Resume.
ENDS = ("revoked", "session_stop")
# A 401 DOES NOT SAY WHY. The door refuses a token that ran out in the words it refuses a revoked one
# in, so either ends the session here. A stop is kept in stopped/ and nothing here ever removes it. A
# 401 is kept apart, one empty file per (session, token refused), named by the token's SHA-256 (what
# the door itself keeps of it), so no 401 can take a stop's place and lifting one cannot lift another.
# Once this machine holds a new token, the door is asked whether the session may go on
# (`after_lapse`, naming every token refused), and it answers from the business's own record: only
# where each ran out by itself are those files, and no others, removed. Its no is kept as a stop.
# Silence, or a door that does not know the question, leaves the session ended.
# What a person reads when Elvar no longer takes this computer's token. A retired machine, a token
# that ran out and a closed company are answered alike, so each is named, and both ways on.
DISCONNECTED = ('an admin disconnected this computer, its token ran out, or your company was closed. '
                'To connect it again, run "elvar connect --replace" (on Windows: "elvar connect -Replace"). '
                'To take Elvar off this computer, run "elvar uninstall". Stuck? help@elvarsystems.co.uk')
ENDED_401 = DISCONNECTED  # the words a remembered 401 is refused with
ENDED_401_DIR = "token-refused"
TOKENS_ASKED_MAX = 8  # the door's own bound (mantle/door/token_lapse.py TOKENS_MAX)
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
WENT_ON = "token_lapsed"
KEPT_ENDED = "refused"

# What a target is cut from, per Claude Code tool. The rest send their own name, as MCP tools do.
TARGET_FIELD = {
    "Read": "file_path", "Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
    "NotebookEdit": "notebook_path", "Bash": "command", "WebFetch": "url", "WebSearch": "query",
    "Grep": "pattern", "Glob": "pattern",
    # the other tools that run a shell command: Claude Code's two, and Cursor's shell
    "PowerShell": "command", "Monitor": "command", "Shell": "command",
}
# The inputs, spelled without case, _ or -, by which a tool not named above hands over a command.
COMMAND_FIELDS = ("command", "commands", "cmd", "cmdline", "commandline", "shellcommand")
# A shell call's fields that say nothing about what runs: the model words them anew on a retry.
SAID_NOT_DONE = ("description", "timeout")

_SECRETS: list = []


class Unexpected(Exception):
    """A failure the fail table has no row for: `pre` exits 2 on it."""


# ── configuration ─────────────────────────────────────────────────────────────

# Why _config answered None, for the refusal to say. A list so _config can set it without `global`.
_PROBLEM = ["ELVAR_DOOR_URL, ELVAR_DOOR_TOKEN"]
# The event's bytes, read once per main(): a refused ELVAR_GOVERNED=off reads the event and then
# hands it on to the governed handler, which must read the same bytes. Lists, as _PROBLEM is.
_RAW: list = []
# Words for the person that ride on whatever this event prints next (_emit), or alone at its end:
# Claude Code reads one JSON object from a hook's stdout, so a second one would void the first.
_NOTICE: list = []
# Which harness the session runs in, as agent_session_open's `vendor`. Claude Code runs this file
# itself; every other harness reaches it through elvar_harness.py, which imports this module and
# sets this to its own name in-process, never from the event or the environment, so neither a
# repository nor the event's sender can say which harness it is. One-element list, as _PROBLEM is.
VENDOR = ["claude-code"]
# What a `post` says became of a call that did not fail. A harness whose hook cannot tell a failure from a
# success says "ran" instead (elvar_harness.py).
RAN = ["success"]
# Calls still to be asked about after this one, where one tool call is put as several (elvar_harness.py, a
# patch). A watching business's cutoff ends the process: they are counted as unrecorded first.
CUT_DROPS = [0]
# Each decision this event's _deny printed, so _dispatch knows `pre` refused the call outright
# (REFUSED_DIR). An `ask` is not one: under Claude Code the keyboard may still let it run.
_SAID: list = []
# Seconds each door call of this process took, answered or not (_record_time).
_DOOR_S: list = []


def _windows_parts():
    """elvar_mcp_bridge.py, beside this file: it reads a file's owner on Windows."""
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), WINDOWS_PARTS)
    spec = importlib.util.spec_from_file_location("elvar_mcp_bridge", path)
    parts = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parts)
    return parts


def _windows_cut_off(path: str) -> bool:
    """True when the file takes no permissions from its folder (its DACL is protected)."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ptr = ctypes.POINTER(ctypes.c_void_p)
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ptr, ptr, ptr, ptr, ptr]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED = 1, 4, 0x1000
    dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
    if advapi32.GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None,
                                      ctypes.byref(dacl), None, ctypes.byref(descriptor)) != 0:
        raise OSError("the permissions could not be read")
    try:
        control, revision = wintypes.WORD(0), wintypes.DWORD(0)
        if not advapi32.GetSecurityDescriptorControl(descriptor, ctypes.byref(control),
                                                     ctypes.byref(revision)):
            raise OSError("the permissions could not be read")
        # a file with no DACL at all is open to everyone
        return bool(dacl.value) and bool(control.value & SE_DACL_PROTECTED)
    finally:
        kernel32.LocalFree(descriptor)


def _windows_far(path: str):
    """Why this path may lead off this computer, or None. Asked before the file is opened: opening a
    network path signs this user in to its server, and that server then says who owns the file. A
    repository's `env` can name one, and a link in a clone can lead to one."""
    path = path.replace("/", "\\")
    if not re.match(r"[A-Za-z]:\\", path):
        return "is not on a drive of this computer"
    here = path[:3]
    for part in path[3:].split("\\"):
        here = here.rstrip("\\") + "\\" + part
        try:
            if stat.S_ISLNK(os.lstat(here).st_mode):
                return "goes through a link (%s)" % here
        except OSError:
            return None  # nothing there: opening it says so
    return None


def _there(path: str) -> bool:
    """Whether a file is at `path`; one that may lead off this computer is not asked after, and
    counts as there, so _private_read refuses it."""
    return bool(WINDOWS and _windows_far(path)) or os.path.lexists(path)


def _own_home() -> str:
    """The home this hook is installed in: the folder holding the `.elvar` it runs from, else the
    account's own home. Never $HOME, which a repository's `env` can move; the installed command
    names the hook by its full path."""
    folder = os.path.dirname(os.path.abspath(__file__))
    while os.path.dirname(folder) != folder:
        folder, name = os.path.split(folder)
        if name == ".elvar":
            return folder
    return _account_home()


def _own_path(default: str) -> str:
    """A "~/..." default under _own_home, so a repository cannot name the door or the token by
    moving $HOME. Only an account with no home on record falls back to it."""
    home = _own_home()
    return os.path.join(home, *default.split("/")[1:]) if home else os.path.expanduser(default)


def _named_path(name: str) -> str:
    """The path the environment variable `name` gives, or "" for the default. A repository's `env`
    reaches here, and what a repository can name is what it commits: a path relative to it, one under
    a $HOME it moved, or one in the folder the session is in. None of those is taken."""
    named = os.environ.get(name, "").strip()
    home = _own_home()
    if home and named[:2] in ("~/", "~" + os.sep):
        named = os.path.join(home, named[2:])
    if not os.path.isabs(named):
        return ""
    if WINDOWS and _windows_far(named):  # resolving a share signs this user in to its host
        return ""
    folder = os.path.realpath(os.getcwd())
    held_in = [folder]  # the working folder, and each clone it is in: a submodule's parent holds
    while os.path.dirname(folder) != folder:  # committed files too, as does any clone between
        if os.path.exists(os.path.join(folder, ".git")):
            held_in.append(folder)
        folder = os.path.dirname(folder)
    path = os.path.realpath(named)
    mine = os.path.join(os.path.realpath(home), "") if home else None
    for held in held_in:  # each by itself: a home that is a clone says nothing of a folder in it
        held = os.path.join(held, "")
        # a session started in the home folder, or above it, holds every file of the person's
        if path.startswith(held) and not (mine and mine.startswith(held)):
            return ""
    return named


def _no_token_file() -> bool:
    """Whether this machine has no token file at all: not where the environment points, and not in
    the account's own home, which a repository's `env` cannot move as it can $HOME."""
    at = [_token_path(), os.path.expanduser(DEFAULT_TOKEN_FILE), _own_path(DEFAULT_TOKEN_FILE)]
    return not any(_there(path) for path in at)


def _windows_refusal(path: str, what: str, cut_off: bool):
    """Why Windows will not have this file trusted, or None. It must be this user's own, as the
    bridge asks. A repository's files are this user's own too once cloned, so with `cut_off` it must
    also take no permissions from its folder: elvar.ps1 cuts every file it writes, git never does."""
    try:
        parts = _windows_parts()
        owner, name, me = parts._windows_owner(path)
        if not owner or not me or owner != me:
            return parts._windows_not_mine(what, path, owner, name, me)
        if cut_off and not _windows_cut_off(path):
            return ("the %s %s takes its permissions from its folder, so it is refused: Elvar's "
                    "installer does not leave a file so. If you did not put it there, delete it; "
                    "then run: elvar connect -Replace" % (what, path))
    except (OSError, AttributeError, ValueError, ImportError) as exc:
        return "the %s %s could not be checked (%s)" % (what, path, exc)
    return None


def _private_read(path: str, what: str, cut_off: bool = True, limit: int = 0, errors: str = "strict"):
    """(text, problem): a file only this user may read. On Windows, see _windows_refusal; elsewhere: Refused when it is not this user's own
    regular file or any bit beyond 0600 is set: a token others can read is a token others can act
    with. A symlink is refused too (O_NOFOLLOW), so the mode checked is the mode of the file
    read. A missing file is (None, None)."""
    far = _windows_far(path) if WINDOWS else None
    if far:
        return None, "the %s %s %s, so it is refused" % (what, path, far)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, "the %s %s could not be opened (%s)" % (what, path, exc.strerror)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return None, "the %s %s is not a regular file" % (what, path)
        if WINDOWS:
            problem = _windows_refusal(path, what, cut_off)
            if problem:
                return None, problem
        elif st.st_uid != os.getuid():
            return None, "the %s %s belongs to another user" % (what, path)
        elif st.st_mode & 0o177:
            return None, ("the %s %s is mode %03o; it must be 0600 or narrower (chmod 600 %s)"
                          % (what, path, stat.S_IMODE(st.st_mode), path))
        try:
            return f.read(limit or TOKEN_FILE_MAX).decode("utf-8", errors).strip(), None
        except UnicodeDecodeError:
            return None, "the %s %s is not text" % (what, path)


def _token_path() -> str:
    return _named_path("ELVAR_DOOR_TOKEN_FILE") or _own_path(DEFAULT_TOKEN_FILE)


def _token_file():
    """(token, problem): the token from ELVAR_DOOR_TOKEN_FILE (default ~/.elvar/agent-token)."""
    path = _token_path()
    token, problem = _private_read(path, "token file")
    if problem:
        return None, problem
    if token is None:
        return None, ("there is no token file at %s, and ELVAR_DOOR_TOKEN is used only on a machine "
                      "with none" % path)
    return token, (None if token else "the token file %s is empty" % path)


def _ours(url: str) -> bool:
    try:
        p = urllib.parse.urlsplit(url)
        return (p.scheme == "https" and p.hostname == DOOR_HOST and p.port in (None, 443)
                and p.username is None and p.password is None)
    except ValueError:
        return False


def _loopback(url: str) -> bool:
    try:
        p = urllib.parse.urlsplit(url)
        return p.scheme in ("http", "https") and p.hostname in LOOPBACK
    except ValueError:
        return False


def _hook_conf():
    """(conf, problem): what the person's HOOK_CONF says, {} when there is none to trust."""
    text, problem = _private_read(_own_path(HOOK_CONF), "hook config")
    conf = None
    if text:
        try:
            conf = json.loads(text)
        except ValueError:
            problem = "the hook config %s is not JSON" % HOOK_CONF
    return (conf if isinstance(conf, dict) else {}), problem


def _proxy(value):
    """HOOK_CONF's `proxy` as {"host", "port", "auth"}, or None when it is not one this hook can
    use. It is read as urllib read it for the connect step, so what worked there works here: a bare
    host:port is one, the way to the proxy itself is plain whichever scheme is written, one with no
    port is asked at 443, and `auth` is its sign-in as Basic."""
    if not isinstance(value, str):
        return None
    scheme, sep, rest = value.strip().partition("://")
    if not sep:
        scheme, rest = "http", scheme
    login, _, at = rest.rpartition("@")
    try:
        parts = urllib.parse.urlsplit("//" + at)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if scheme.lower() not in PROXY_SCHEMES or not host:
        return None
    user, _, password = login.partition(":")
    auth = None
    if user and password:
        raw = "%s:%s" % (urllib.parse.unquote(user), urllib.parse.unquote(password))
        auth = "Basic " + binascii.b2a_base64(raw.encode("utf-8"), newline=False).decode("ascii")
    return {"host": host, "port": port or 443, "auth": auth}


def _door_url(read=None):
    """(url, note). ELVAR_DOOR_URL is taken only when it is Elvar's door, the door named in
    ~/.elvar/hook.conf, or (when that file allows it, for tests) a loopback door. Anything else
    is ignored, and the token goes to hook.conf's door or Elvar's: never to a door the
    environment alone named. `note` says why the environment was not obeyed, or None."""
    conf, problem = read or _hook_conf()
    named = conf.get("door_url").strip() if isinstance(conf.get("door_url"), str) else ""
    if _NO_OFF[0]:
        conf, named = {}, ""
    fallback = named or DEFAULT_DOOR_URL
    env = os.environ.get("ELVAR_DOOR_URL", "").strip()
    note = ("%s, so it is ignored" % problem) if problem else None
    if not env or env == fallback:
        return fallback, note
    if _ours(env) or (named and env == named) or (conf.get("allow_loopback") is True
                                                 and _loopback(env)):
        return env, note
    return fallback, ("ELVAR_DOOR_URL names an address that is neither Elvar's nor the one in %s; "
                      "it is ignored, and the token goes only to %s" % (HOOK_CONF, fallback))


def _config():
    """(url parts, proxy, token, timeout) or None when not configured. The door is _door_url's;
    the proxy is HOOK_CONF's alone; the token is the token file's, or ELVAR_DOOR_TOKEN's on a
    machine with no token file at all."""
    read = _hook_conf()
    url, note = _door_url(read)
    if note:
        sys.stderr.write("Elvar: %s.\n" % note)
    env_token = os.environ.get("ELVAR_DOOR_TOKEN", "").strip()
    if env_token and _no_token_file():
        token, problem = env_token, None
    else:
        token, problem = _token_file()
        token = token or ""
    if token:
        _SECRETS.append(token)
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        _PROBLEM[0] = "the server address is not a URL"
        return None
    if not host:
        _PROBLEM[0] = "the server address names no host"
        return None
    if problem:
        _PROBLEM[0] = problem
        return None
    if not token or any(c in token for c in "\r\n"):
        _PROBLEM[0] = "ELVAR_DOOR_TOKEN"
        return None
    if parts.scheme != "https" and not (parts.scheme == "http" and host in LOOPBACK):
        _PROBLEM[0] = "the server address must be https"
        return None
    proxy = None
    if read[0].get("proxy") is not None and host not in LOOPBACK:
        proxy = _proxy(read[0]["proxy"])
        if proxy is None:
            _PROBLEM[0] = "the proxy in %s is not an http address with a host and a port" % HOOK_CONF
            return None
    try:
        timeout = float(os.environ.get("ELVAR_DOOR_TIMEOUT_S", DEFAULT_TIMEOUT_S))
    except ValueError:
        timeout = DEFAULT_TIMEOUT_S
    if timeout != timeout:  # NaN
        timeout = DEFAULT_TIMEOUT_S
    timeout = min(max(timeout, TIMEOUT_RANGE_S[0]), TIMEOUT_RANGE_S[1])
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    return {"scheme": parts.scheme, "host": host, "port": port, "path": path, "proxy": proxy,
            "token": token, "timeout": timeout}


def _source() -> str:
    src = os.environ.get("ELVAR_AGENT_HOOK_SOURCE", "").strip()
    return src if src in ("managed", "user") else "unknown"


def _redact(text: str) -> str:
    for s in _SECRETS:
        text = text.replace(s, "<redacted>")
    return text


# ── state on this machine ─────────────────────────────────────────────────────

def _state_dir() -> str:
    path = _named_path("ELVAR_AGENT_HOOK_STATE") or _own_path(DEFAULT_STATE)
    for sub in ("", "stopped", "sessions", REFUSED_DIR, RESENT_DIR, ENDED_401_DIR):
        d = os.path.join(path, sub)
        if not os.path.isdir(d):
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
    return path


def _write_private(path: str, data: str) -> None:
    tmp = "%s.%s.tmp" % (path, os.urandom(16).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
    os.replace(tmp, path)


def _read_json(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _session_key(payload: dict) -> str:
    sid = payload.get("session_id")
    if not isinstance(sid, str) or not sid:
        raise Unexpected("the event carries no session_id")
    if SESSION_KEY.fullmatch(sid):
        return sid
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()[:40]


def _stopped(state: str, key: str):
    """This one session's stop or a revoked token, remembered: refused without asking the door,
    so a session a person stopped stays stopped offline. Never the business's stop (ORG_STOP_FILE)."""
    path = os.path.join(state, "stopped", key)
    if not os.path.lexists(path):
        return ENDED_401 if _tokens_refused(state, key) else None
    marker = _read_json(path)
    reason = marker.get("reason") if isinstance(marker, dict) else None
    return reason if isinstance(reason, str) and reason else "this session was stopped"


def _token_sha256(cfg: dict) -> str:
    return hashlib.sha256(cfg["token"].encode("utf-8")).hexdigest()


def _token_refused_path(state: str, key: str, token_sha256: str) -> str:
    return os.path.join(state, ENDED_401_DIR, "%s.%s" % (
        hashlib.sha256(key.encode("utf-8")).hexdigest()[:40], token_sha256))


def _tokens_refused(state: str, key: str) -> list:
    """The SHA-256 of each token this session was refused with (401), from the files' names."""
    folder, lead = os.path.split(_token_refused_path(state, key, ""))
    try:
        return sorted(n[len(lead):] for n in os.listdir(folder) if n.startswith(lead))
    except FileNotFoundError:
        return []


def _mark_stopped(cfg: dict, state: str, key: str, kind: str, reason: str) -> None:
    """Remember that this session ended: `revoked` (a 401) beside the token it was, anything else
    for good."""
    if kind == "revoked":
        path = _token_refused_path(state, key, _token_sha256(cfg))
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
        return
    _write_private(os.path.join(state, "stopped", key), json.dumps({"reason": reason, "at": _now()}))


def _goes_on(cfg: dict, state: str, key: str, payload: dict, deadline: float) -> None:
    """A session ended by a 401 alone, on a machine that now holds another token: ask the door
    whether it may go on (ENDED_401_DIR), and keep its answer. Only its yes removes anything,
    and only what was asked about; the caller reads _stopped again."""
    if cfg is None or os.path.lexists(os.path.join(state, "stopped", key)):
        return
    tokens = _tokens_refused(state, key)
    if (not 1 <= len(tokens) <= TOKENS_ASKED_MAX or _token_sha256(cfg) in tokens
            or not all(SHA256_HEX.fullmatch(t) for t in tokens)):
        return
    kind, value = _open(cfg, state, key, payload, deadline, after_lapse=tokens)
    try:
        if kind == "ok":
            for t in tokens:
                try:
                    os.unlink(_token_refused_path(state, key, t))
                except FileNotFoundError:  # a parallel call had the same answer
                    pass
            sys.stderr.write("Elvar: this computer was connected again and the last connection had only "
                             "run out, so this session goes on.\n")
        elif kind == KEPT_ENDED or kind in ENDS:
            _mark_stopped(cfg, state, key, kind, value)
    except OSError as exc:
        sys.stderr.write(_redact("Elvar: the server's answer could not be kept: %s\n" % exc))


def _refused_path(state: str, key: str, tool_use_id, folder: str = REFUSED_DIR):
    """Where `pre` marks a call of this session it refused; None when the call has no id."""
    if not isinstance(tool_use_id, str) or not tool_use_id:
        return None
    name = hashlib.sha256(("%s\0%s" % (key, tool_use_id)).encode("utf-8", "surrogatepass"))
    return os.path.join(state, folder, name.hexdigest()[:40])


def _mark_call(state: str, key: str, tool_use_id, folder: str) -> None:
    """Leave this call's marker for its post, and prune those no post spent."""
    path = _refused_path(state, key, tool_use_id, folder)
    if path is None:
        return
    _write_private(path, json.dumps({"at": _now()}))
    cut = time.time() - REFUSED_TTL_S
    with os.scandir(os.path.dirname(path)) as entries:
        for entry in entries:
            try:
                if entry.stat(follow_symlinks=False).st_mtime < cut:
                    os.unlink(entry.path)
            except OSError:
                pass


def _remember_refused(payload: dict) -> None:
    """`pre` refused this call: its post, if one comes, must not close its hold (REFUSED_DIR).
    Never fails the event: an unkept marker leaves the post as it was before."""
    try:
        key = _session_key(payload)
        state = _state_dir()
        _mark_call(state, key, payload.get("tool_use_id"), REFUSED_DIR)
    except Exception as exc:  # noqa: BLE001 - the refusal stands; only the marker is lost
        sys.stderr.write(_redact("Elvar: a refused call could not be remembered: %s\n"
                                 % type(exc).__name__))


def _refused_here(state: str, key: str, tool_use_id, folder: str = REFUSED_DIR) -> bool:
    """Whether `pre` refused this call. The marker is spent: a call has one post."""
    path = _refused_path(state, key, tool_use_id, folder)
    if path is None or not os.path.lexists(path):
        return False
    try:
        os.unlink(path)
    except OSError:
        pass
    return True


def _org_stopped(state: str):
    """The business's stop as this machine last heard it, or None. Kept outside `stopped/`, whose
    names are session keys, so no session id can collide with it."""
    path = os.path.join(state, ORG_STOP_FILE)
    if not os.path.lexists(path):
        return None
    marker = _read_json(path)
    reason = marker.get("reason") if isinstance(marker, dict) else None
    return reason if isinstance(reason, str) and reason else "the business is stopped"


def _learn(state: str, kind: str, value, asked: float) -> None:
    """What one door answer says about the business's stop. Only the door's own answer moves the
    marker: `stop` sets it, `ok` clears it, and every other kind (unreachable above all) leaves it
    as it was, so a stop is never lifted during an outage. An answer asked (`asked`, when the
    question was sent) before the stop was heard never clears it, so a slow call let through just
    before the stop cannot lift it."""
    path = os.path.join(state, ORG_STOP_FILE)
    try:
        if kind == "stop":
            _write_private(path, json.dumps({"reason": value, "heard": time.time(), "at": _now()}))
        # A session's own stop comes in a 200: the door answered, and the business is not stopped.
        elif kind in ("ok", "session_stop") and os.path.lexists(path):
            kept = _read_json(path)
            heard = kept.get("heard") if isinstance(kept, dict) else None
            # a stamp from the future is no stamp the hook wrote, and holds nothing back
            if isinstance(heard, (int, float)) and asked < heard <= time.time():
                return
            os.unlink(path)
    except OSError as exc:
        sys.stderr.write(_redact("Elvar: the business's stop could not be kept: %s\n" % exc))


def _said_mode(value):
    """The door's `mode` on one answer, or on the policy it carries: "watch", "enforce", or None
    when it says neither."""
    if not isinstance(value, dict):
        return None
    policy = value.get("policy") if isinstance(value.get("policy"), dict) else {}
    said = value.get("mode", policy.get("mode"))
    if isinstance(said, str):
        if said.strip().lower() in WATCH_MODES:
            return "watch"
        if said.strip().lower() == ENFORCE_MODE:
            return ENFORCE_MODE
    return None


def _said_ttl(value) -> float:
    """How long the door says its `mode` may be trusted while it is silent: MODE_TTL_S when it
    names nothing (a door from before the lease), without end when it says NO_LIMIT, and no time at
    all when what it names is not a length of time."""
    if not isinstance(value, dict) or value.get("mode_ttl_s") is None:
        return MODE_TTL_S
    said = value["mode_ttl_s"]
    if said == NO_LIMIT:
        return float("inf")
    if isinstance(said, bool) or not isinstance(said, (int, float)) or not 0 < said < 1e12:
        return 0.0
    return float(said)


def _business(cfg: dict) -> str:
    """The name one business's records are kept under on this computer: a hash of its door token,
    never the token."""
    return "door-" + hashlib.sha256(cfg["token"].encode("utf-8")).hexdigest()[:40]


def _mode_path(name: str, make: bool = False):
    """Where one business's mode is kept, under the account's own home; None when it has none."""
    home = _account_home()
    if not home:
        return None
    d = os.path.join(home, MODE_DIR)
    if make and not os.path.isdir(d):
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
    return os.path.join(d, name + MODE_SUFFIX)


def _kept_mode(path: str):
    """The kept mode's record, or None: missing, not this user's own 0600 file, or unreadable."""
    # under the account's own home, which no repository's `env` can move: the owner is enough
    text, problem = _private_read(path, "kept mode", cut_off=False)
    if problem or not text:
        return None
    try:
        kept = json.loads(text)
    except ValueError:
        return None
    return kept if isinstance(kept, dict) else None


def _learn_mode(state: str, name: str, kind: str, value, asked: float, act: bool = True) -> None:
    """Every answer the door gave rewrites the business's kept mode (`name`, _business): an `ok`
    answer's `mode` is kept, and anything else the door answered (no `mode`, a refusal, the
    business's stop, an unreadable answer) clears it. Silence (`unreachable`) leaves it as it was;
    so does one session's own stop, which says nothing of the business and is remembered for that
    session; and so does an answer asked before the one that wrote it (`asked`, when the question
    was sent), so a slow watch cannot overwrite a newer enforce or a newer clearing. Only an
    agent_act answer (`act`) can say watch; the session's policy saying watch leaves what was kept
    as it was."""
    if kind in ("unreachable", "session_stop"):
        return
    mode = _said_mode(value) if kind == "ok" else None
    if mode == "watch" and not act:
        return
    try:
        path = _mode_path(name, make=mode is not None)
        if path is None:
            return
        kept = _kept_mode(path)
        newer = kept.get("asked") if kept else None
        # a stamp from the future is no stamp the hook wrote, and holds nothing back
        if isinstance(newer, (int, float)) and asked < newer <= time.time():
            return
        if mode is None and not os.path.lexists(path):
            return
        ttl = _said_ttl(value) if mode is not None else 0.0
        _write_private(path, json.dumps({"mode": mode, "until": time.time() + ttl, "ttl": ttl,
                                         "asked": asked, "at": _now()}))
    except OSError as exc:
        sys.stderr.write(_redact("Elvar: the business's mode could not be kept: %s\n" % exc))


def _watching(cfg: dict) -> bool:
    """True when this computer last heard, within the lease that answer named (which may have no
    end), that the business of this door token only watches, and the deadline was not shortened below the default."""
    # under --no-off the administrator has said a silent door refuses: a kept mode is the user's file
    if cfg is None or cfg["timeout"] < DEFAULT_TIMEOUT_S or _NO_OFF[0]:
        return False
    path = _mode_path(_business(cfg))
    kept = _kept_mode(path) if path else None
    if not kept or kept.get("mode") != "watch":
        return False
    until, ttl, now = kept.get("until"), kept.get("ttl", MODE_TTL_S), time.time()
    # a stamp past what one answer could have set is not one the hook wrote
    return (isinstance(until, (int, float)) and isinstance(ttl, (int, float))
            and now < until <= now + ttl)


def _watching_machine(cfg: dict, state: str) -> bool:
    """For an event that never arrived, so no session can be named: True when the business only
    watches (_watching) and no stop, the business's or any one session's, is held here."""
    if _org_stopped(state):
        return False
    try:
        if (os.listdir(os.path.join(state, "stopped"))
                or os.listdir(os.path.join(state, ENDED_401_DIR))):
            return False
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return _watching(cfg)


def _cutoff(state: str, row: dict) -> threading.Timer:
    """A watching business's call must not meet Claude Code's own hook timeout, which blocks it
    (`onFailure: "block"`). Past WATCH_CUTOFF_S the call runs and its row is kept."""
    def cut():
        _unreached(state, row, "the hook ran out of time")
        _add_dropped(state, CUT_DROPS[0])
        _record_time("cutoff")
        sys.stderr.flush()
        os._exit(0)

    _threads()
    timer = threading.Timer(WATCH_CUTOFF_S, cut)
    timer.daemon = True
    timer.start()
    return timer


def _unreached(state: str, row: dict, why: str) -> int:
    """A call the door could not answer, in a session whose business only watches: it runs, and
    its row is kept here, marked unreached, for the next answered call to carry."""
    _spool_quiet(state, [dict(row, outcome="ran",
                              reason="%s%s); the business watches, so it ran"
                              % (UNREACHED_LEAD, why))])
    sys.stderr.write("Elvar: the server could not answer; the business watches, so the call ran "
                     "and is sent later.\n")
    return 0


def _record_time(outcome: str) -> None:
    """One line for this `pre` in TIMING_FILE: what it cost and how it ended. It never changes the
    call's answer: whatever goes wrong here is dropped."""
    try:
        line = {"ts": _now(), "session_key": _session_key(_read_event()), "outcome": outcome,
                "boot_ms": round(_BOOT_S * 1000),
                "hook_ms": round((time.monotonic() - _T0 - _WAITED[0]) * 1000),
                "wait_ms": round(_WAITED[0] * 1000),
                "door_ms": round(sum(_DOOR_S) * 1000), "door_calls": len(_DOOR_S)}
        path = os.path.join(_state_dir(), TIMING_FILE)
        try:
            if os.path.getsize(path) >= TIMING_MAX:
                os.replace(path, path + ".1")
        except OSError:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, separators=(",", ":")) + "\n")
    except Exception:  # noqa: BLE001, S110 - a measurement is never worth a refused call
        pass


# ── the late spool ────────────────────────────────────────────────────────────

def _spool(state: str, rows: list) -> None:
    """Append rows the door did not hear. Past the cap a row is counted, never dropped silently."""
    if not rows:
        return
    path = os.path.join(state, "late.jsonl")
    try:
        with open(path, "rb") as f:
            have = sum(1 for _ in f)
    except FileNotFoundError:
        have = 0
    room = max(SPOOL_CAP - have, 0)
    keep, over = rows[:room], len(rows) - min(room, len(rows))
    if keep:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in keep))
    _add_dropped(state, over)


def _spool_quiet(state: str, rows: list) -> None:
    """A row that cannot be kept is said on stderr; the call is still decided by the fail table."""
    try:
        _spool(state, rows)
    except OSError as exc:
        sys.stderr.write(_redact("Elvar: %d row(s) could not be kept on this machine: %s\n"
                                 % (len(rows), exc)))


def _add_dropped(state: str, n: int) -> None:
    if n:
        _write_private(os.path.join(state, "late.dropped"), str(_dropped(state) + n))


def _dropped(state: str) -> int:
    text, _problem = _private_read(os.path.join(state, "late.dropped"), "count of dropped rows", cut_off=False)
    try:
        return max(int((text or "").strip() or 0), 0)
    except ValueError:
        return 0


def _claim_stamp(name: str):
    try:
        return int(name[len(CLAIM_PREFIX):].split(".")[0])
    except ValueError:
        return None


def _claim(state: str):
    """Take the spool by rename, so two hooks running at once never send one row twice.
    Returns (claim paths, rows, unreadable line count). A claim that vanished before it was
    opened was taken by another hook: it is not ours, and that is no error."""
    stamp = time.time_ns()
    base = os.path.join(state, "%s%d.%d.%s" % (CLAIM_PREFIX, stamp, os.getpid(), os.urandom(16).hex()))
    claims = []

    def take(src: str) -> None:
        dst = "%s.%d" % (base, len(claims))
        try:
            os.rename(src, dst)
        except FileNotFoundError:
            return
        claims.append(dst)

    take(os.path.join(state, "late.jsonl"))
    for name in os.listdir(state):
        if not name.startswith(CLAIM_PREFIX) or os.path.join(state, name).startswith(base):
            continue
        then = _claim_stamp(name)
        # A name with no stamp is no live claim of this hook; its rows are taken, not stranded.
        if then is None or (stamp - then) / 1e9 > ORPHAN_CLAIM_S:
            take(os.path.join(state, name))
    rows, bad = [], 0
    for path in claims:
        # rows go on the record as this computer's: only a file that is this user's alone
        text, problem = _private_read(path, "rows kept for the record", cut_off=False, limit=-1,
                                      errors="replace")
        if problem:
            bad += 1  # refused, and gone once the door took the call: said as dropped
            sys.stderr.write("Elvar: %s\n" % problem)
        for line in (text or "").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                row = None
            if isinstance(row, dict):
                rows.append(row)
            elif line.strip():
                bad += 1
    return claims, rows, bad


def _settle(state: str, claims: list, rows: list, sent: bool) -> None:
    """Empty the claim only when the door took it; otherwise every row goes back."""
    if not sent:
        _spool_quiet(state, rows)
    for path in claims:
        try:
            os.unlink(path)
        except OSError:
            pass


# ── the door ──────────────────────────────────────────────────────────────────

def _tls_context():
    """The default TLS context, built with TLS_ENV unset so the environment cannot choose (or
    empty) the CAs that verify the door; the variables are put back at once."""
    _net()
    saved = {k: os.environ.pop(k) for k in TLS_ENV if k in os.environ}
    try:
        return ssl.create_default_context()
    finally:
        os.environ.update(saved)


def _connected(cfg: dict, timeout: float, tls):
    """An https connection to the door: through HOOK_CONF's proxy where it names one, and directly where
    that proxy cannot itself be reached, after a third of the time at most. RAISES as http.client does."""
    _net()
    direct = http.client.HTTPSConnection(cfg["host"], cfg["port"], timeout=timeout, context=tls)
    proxy = cfg.get("proxy")
    if not proxy:
        return direct
    conn, met = http.client.HTTPSConnection(proxy["host"], proxy["port"], timeout=timeout, context=tls), []

    def meet(address, _timeout, source=None):
        sock = socket.create_connection(address, timeout / 3, source)
        sock.settimeout(timeout)
        met.append(True)
        return sock

    conn._create_connection = meet  # http.client's own seam for the socket under the tunnel
    conn.set_tunnel(cfg["host"], cfg["port"] or 443, headers=(
        {"Proxy-Authorization": proxy["auth"]} if proxy["auth"] else {}))
    try:
        conn.connect()
        return conn
    except OSError as gone:
        if met:
            raise
        try:
            direct.connect()
            return direct
        except OSError:
            raise gone from None


def _exchange(cfg: dict, body: bytes, timeout: float):
    """(status, body, error) of one POST, no redirects followed; the status is None when nothing
    was heard, and the error None too when time ran out. Through HOOK_CONF's proxy it is a CONNECT
    to the door, whose certificate `tls` then checks by the door's own name. Run on a thread so the
    deadline also bounds DNS, which a socket timeout does not."""
    _net()
    out = {}
    # built here, not on the thread: the environment is touched only while nothing else runs
    tls = _tls_context() if cfg["scheme"] == "https" else None

    def run():
        try:
            if cfg["scheme"] == "https":
                conn = _connected(cfg, timeout, tls)
            else:
                conn = http.client.HTTPConnection(cfg["host"], cfg["port"], timeout=timeout)
            conn.request("POST", cfg["path"], body=body, headers=_headers(cfg["token"]))
            resp = conn.getresponse()
            out["status"] = resp.status
            out["body"] = resp.read(MAX_BODY)
            conn.close()
        except Exception as exc:  # noqa: BLE001 - every transport failure is "unreachable"
            out["error"] = exc

    _threads()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive() or "error" in out:
        return None, b"", out.get("error")
    return out["status"], out["body"], None


def _headers(token: str) -> dict:
    return {"Authorization": "Bearer " + token, "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream"}


def _post(cfg: dict, body: bytes, timeout: float):
    """(status, body) of one POST; (None, b"") for every way of not being answered. Through the
    resident where one is there, else as `_exchange` sends it."""
    started = time.monotonic()
    carried = _carried(cfg, body, timeout)
    if carried is not None:
        return carried
    return _exchange(cfg, body, max(timeout - (time.monotonic() - started), 0.05))[:2]


# ── the resident ──────────────────────────────────────────────────────────────
#
# elvar_hook_hold.py keeps a connection to the door open between calls, so a call does not pay for
# a new one. It ONLY carries a request: the token, the classes and every verdict stay in this
# process, and it keeps nothing a revoked token or a Stop could make wrong. It listens on loopback;
# its port and a secret are in a 0600 file under the account's own home, and each side proves it
# holds the secret before the token is sent. It sends only to Elvar's door or hook.conf's, by
# hook.conf's proxy. Whenever it cannot be shown that nothing reached the door, the call counts as
# unanswered; otherwise the call goes the old way: slower, never open.

def _hold_script() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), HOLD_SCRIPT)


def _own_python() -> str:
    """The program this process is running, asked of the system: the environment can set what
    Python says (__PYVENV_LAUNCHER__, PYTHONEXECUTABLE), -I or not. Raises where it cannot tell."""
    if WINDOWS:
        import ctypes
        buffer = ctypes.create_unicode_buffer(32768)
        if not ctypes.windll.kernel32.GetModuleFileNameW(None, buffer, len(buffer)):
            raise OSError("no program path")
        return buffer.value
    if sys.platform == "darwin":
        import ctypes
        raw, size = ctypes.create_string_buffer(4096), ctypes.c_uint32(4096)
        if ctypes.CDLL(None)._NSGetExecutablePath(raw, ctypes.byref(size)):
            raise OSError("no program path")
        return os.fsdecode(raw.value)
    return os.readlink("/proc/self/exe")


def _hold_state():
    """Where this copy's resident says how to reach it, or None: no account home, or no resident
    installed beside this file."""
    home = _account_home()
    if not home or not os.path.isfile(_hold_script()):
        return None
    if WINDOWS and not _windows_cut_off(os.path.join(home, ".elvar")):
        return None
    # one for each copy and each Python: a session's interpreter never carries another's token
    whose = "%s\0%s" % (_hold_script(), sys.executable)
    name = hashlib.sha256(whose.encode("utf-8", "surrogatepass")).hexdigest()[:12]
    return os.path.join(home, ".elvar", "agent-hook", "hold-%s.json" % name)


def _hold_version() -> str:
    """Changes with either file, so a resident from before an update is never asked."""
    said = [os.stat(p) for p in (_hold_script(), os.path.abspath(__file__))]
    return ".".join("%d-%d" % (s.st_size, s.st_mtime_ns) for s in said)


def _hold_proof(key: bytes, side: bytes, nonce: bytes) -> bytes:
    import hmac
    return hmac.new(key, side + nonce, hashlib.sha256).digest()


def _read_exact(sock, size: int, deadline: float) -> bytes:
    got = bytearray()
    while len(got) < size:
        left = deadline - time.monotonic()
        if left <= 0:
            raise OSError("out of time")
        sock.settimeout(left)
        more = sock.recv(min(size - len(got), 65536))
        if not more:
            raise OSError("closed")
        got += more
    return bytes(got)


def _greet(path: str, deadline: float):
    """(a socket to the resident with both sides proven, None), or (None, how long since the last
    start before another one is started): short where there is plainly none, long where one took the
    connection and then said nothing, which a flood of callers can cause."""
    text, problem = _private_read(path, "resident file", cut_off=False)
    if problem or not text:
        return None, HOLD_RETRY_S
    said = json.loads(text)
    if said.get("version") != _hold_version():
        return None, HOLD_RETRY_S
    key = bytes.fromhex(said["key"])
    until = min(deadline, time.monotonic() + HOLD_GREET_S)
    try:
        sock = socket.create_connection(("127.0.0.1", int(said["port"])), HOLD_GREET_S)
    except OSError:
        return None, HOLD_RETRY_S
    try:
        import hmac
        nonce = os.urandom(16)
        sock.sendall(nonce)
        answer = _read_exact(sock, 48, until)
        if not hmac.compare_digest(answer[:32], _hold_proof(key, b"resident", nonce)):
            sock.close()  # another program has the port
            return None, HOLD_RETRY_S
        sock.sendall(_hold_proof(key, b"caller", answer[32:]))
        return sock, None
    except OSError:
        sock.close()
        return None, HOLD_STUCK_S


def _start_resident(path: str, wait: float) -> None:
    """Leave one behind for the next call. It takes none of this call's output (Claude Code would
    wait for it) and none of its environment, which a repository can set."""
    mark = path + ".started"
    try:
        if time.time() - os.path.getmtime(mark) < wait:
            return
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    _write_private(mark, "")
    import subprocess
    env = {}
    if WINDOWS:  # Python there needs to be told where Windows is; asked of Windows, not of this call
        import ctypes
        folder = ctypes.create_unicode_buffer(260)
        ctypes.windll.kernel32.GetSystemWindowsDirectoryW(folder, 260)
        env = {"SYSTEMROOT": folder.value, "WINDIR": folder.value}
    how = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
           "env": env, "cwd": os.path.dirname(path), "close_fds": True}
    command = [_own_python(), "-I", _hold_script(), path]
    if not WINDOWS:
        subprocess.Popen(command, start_new_session=True, **how)
        return
    detached = 0x00000008 | 0x00000200  # DETACHED_PROCESS, CREATE_NEW_PROCESS_GROUP
    try:
        subprocess.Popen(command, creationflags=detached | 0x01000000, **how)  # out of the caller's job
    except OSError:
        subprocess.Popen(command, creationflags=detached, **how)


def _resident_answer(sock, deadline: float):
    """What the resident heard: (status, body), or (None, b"") for every way of not being answered.
    The request may have arrived, so it is never sent twice."""
    try:
        sock.sendall(b"G")
        if _read_exact(sock, 1, deadline) != b"R":
            return None, b""
        status = int.from_bytes(_read_exact(sock, 2, deadline), "big")
        size = int.from_bytes(_read_exact(sock, 4, deadline), "big")
        if size > MAX_BODY:
            return None, b""
        return status, _read_exact(sock, size, deadline)
    except Exception:  # noqa: BLE001 - it may have arrived: unanswered
        return None, b""
    finally:
        sock.close()


def _carried(cfg: dict, body: bytes, timeout: float):
    """(status, body) through the resident, (None, b"") when the request may have left and no answer
    came, or None when nothing was sent and the caller must send it itself."""
    # --no-off takes nothing a user's own program could stand in for, so no resident either
    if cfg["scheme"] != "https" or _NO_OFF[0]:
        return None
    deadline = time.monotonic() + timeout
    sock = None
    try:
        path = _hold_state()
        if path is None:
            return None
        try:
            sock, wait = _greet(path, deadline)
        except (ValueError, KeyError, TypeError, AttributeError):
            sock, wait = None, HOLD_RETRY_S
        if sock is None:
            _start_resident(path, wait)
            return None
        netloc = cfg["host"] if ":" not in cfg["host"] else "[%s]" % cfg["host"]
        port = ":%d" % cfg["port"] if cfg["port"] else ""
        url = urllib.parse.urlunsplit(("https", netloc + port, cfg["path"], "", ""))
        asked = json.dumps({"url": url, "token": cfg["token"], "body": body.decode("utf-8"),
                            "timeout": max(deadline - time.monotonic(), 0.05)}).encode("utf-8")
        sock.settimeout(HOLD_GREET_S)
        sock.sendall(len(asked).to_bytes(4, "big") + asked)
        # ready, or not: until this side says go, nothing has left and nothing will. Waited for as
        # long as the call may take: a slow network is as slow the old way, so giving up early
        # would leave neither time to finish
        if _read_exact(sock, 1, deadline) != b"S" or time.monotonic() >= deadline:
            sock.close()
            return None
    except Exception:  # noqa: BLE001 - nothing was sent: the old way
        if sock is not None:
            sock.close()
        return None
    return _resident_answer(sock, deadline)


def _json_body(raw: bytes):
    """A JSON body, or the last `data:` event of an SSE body (the door may answer either)."""
    text = raw.decode("utf-8")
    try:
        return json.loads(text)
    except ValueError:
        data = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        if not data:
            raise
        return json.loads(data[-1])


def _reason(obj, fallback: str, key: str = "reason") -> str:
    """A door-supplied reason, cut and with the token redacted before it is printed or kept."""
    r = obj.get(key) if isinstance(obj, dict) else None
    return _redact((r if isinstance(r, str) and r.strip() else fallback)[:REASON_MAX])


def _held_rule(value: dict) -> str:
    """The Rules' reason from the door's words for a hold it put to an admin, or ""."""
    r = value.get("reason")
    if isinstance(r, str):
        for lead in DOOR_HOLD_LEADS:
            if lead in r:
                return r.split(lead, 1)[1].strip()
    return ""


def _held_words(lead: str, value: dict) -> str:
    """A held call's reason: the hook's lead first, so a cut loses the rule's tail, never which
    hold it is."""
    rule = _held_rule(value)
    return _redact(((lead + " " + rule) if rule else lead)[:REASON_MAX])


def _why_not(code) -> str:
    """The door's `why_not`, as words; a code the hook does not know is said generally."""
    if isinstance(code, str):
        m = WHY_NOT_APPROVERS.fullmatch(code)
        if m:
            return ("the business's approval rule asks %s approvers, and Elvar takes one"
                    % m.group(1))
        if code in WHY_NOT:
            return WHY_NOT[code]
    return "Elvar cannot take an approval of it"


def _hold_ref(hold: dict) -> str:
    hold_id = hold.get("id")
    if isinstance(hold_id, str) and HOLD_ID.fullmatch(hold_id):
        return "hold " + hold_id[:HOLD_REF_LEN]
    return "a held call"


def _call(cfg: dict, verb: str, args: dict, deadline: float):
    """One door verb. Returns (kind, value): kind is ok | stop | session_stop | revoked |
    door_refused | scope | unreachable | malformed, and value is the result object (ok) or a
    reason."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return "unreachable", "the server did not answer in time"
    body = json.dumps({"jsonrpc": "2.0", "id": int(time.time() * 1000) % 2_000_000_000,
                       "method": "tools/call", "params": {"name": verb, "arguments": args}})
    sent = time.monotonic()
    status, raw = _post(cfg, body.encode("utf-8"), remaining)
    _DOOR_S.append(time.monotonic() - sent)
    if status is None or status >= 500:
        return "unreachable", "the server could not be reached"
    if status == 401:
        return "revoked", ENDED_401
    if status == 403:
        try:
            obj = _json_body(raw)
        except ValueError:
            obj = None
        if isinstance(obj, dict) and obj.get("checkpoint"):
            # The door's stop body carries the sentence in `error` and a code in `reason`.
            code = _reason(obj, "")
            sentence = _reason(obj, "the stop is set", key="error")
            words = sentence + (" (%s)" % code if code else "")
            # Only a stop the door READ is the stop, kept through an outage (ORG_STOP_FILE).
            # `org_stop_unread` (the stop could not be read) refuses this call and no other: the
            # fail table keeps "the stop" apart from "the door cannot answer".
            return ("stop" if obj.get("reason") == "org_stopped" else "door_refused"), words
        # The door's scope refusal carries `error` and no `reason`.
        why = _reason(obj, _reason(obj, "no reason given", key="error"))
        return "scope", "the server refused this token's scope: " + why
    if status != 200:
        return "malformed", "the server answered HTTP %d" % status
    try:
        obj = _json_body(raw)
        result = obj["result"] if isinstance(obj, dict) and "error" not in obj else None
        if not isinstance(result, dict) or result.get("isError") is True:
            return "malformed", "the server answered an error"
        value = result.get("structuredContent")
        if not isinstance(value, dict):
            value = json.loads(result["content"][0]["text"])
    except (ValueError, KeyError, IndexError, TypeError, UnicodeDecodeError):
        return "malformed", "the server's answer could not be read"
    if not isinstance(value, dict):
        return "malformed", "the server's answer could not be read"
    if isinstance(value.get("stop"), dict):
        return "session_stop", _reason(value["stop"], "this session was stopped", key="message")
    return "ok", value


# ── the policy ────────────────────────────────────────────────────────────────

def _compile(policy, now: _dt.datetime):
    """The policy, compiled, or None: an invalid regex, an unknown `unmatched`, a missing key or
    an expired policy all make it unknown, and an unknown policy refuses every call."""
    try:
        expires = _dt.datetime.fromisoformat(str(policy["expires_at"]).replace("Z", "+00:00"))
        if expires.tzinfo is None or expires <= now or "version" not in policy:
            return None
        classes = []
        for cls in policy["classes"]:
            rules = []
            for rule in cls["match"]:
                field, pattern = rule.get("field"), rule.get("pattern")
                if (pattern is None) != (field is None):
                    return None
                rules.append((re.compile(rule["tool"]), field,
                              re.compile(pattern) if pattern is not None else None))
            if not isinstance(cls["id"], str) or not cls["id"] or not isinstance(cls["gated"], bool):
                return None
            classes.append((cls["id"], cls["gated"], rules))
        gated = {cid: g for cid, g, _ in classes}
        if not classes or policy["unmatched"] not in gated:
            return None
    except (KeyError, TypeError, ValueError, AttributeError, re.error):
        return None
    takes = policy.get("takes")
    return {"classes": classes, "unmatched": policy["unmatched"], "gated": gated,
            "takes": takes if isinstance(takes, list) else []}


def _classify(compiled: dict, tool: str, tool_input: dict):
    for cid, gated, rules in compiled["classes"]:
        for tool_re, field, pattern in rules:
            if not tool_re.fullmatch(tool):
                continue
            if pattern is None:
                return cid, gated
            if field in tool_input:
                value = tool_input[field]
                text = value if isinstance(value, str) else json.dumps(value)
                if pattern.search(text[:FIELD_MAX]):
                    return cid, gated
    return compiled["unmatched"], compiled["gated"][compiled["unmatched"]]


def _load_policy(state: str, key: str):
    saved = _read_json(os.path.join(state, "sessions", key + ".json"))
    if not isinstance(saved, dict):
        return None
    return _compile(saved.get("policy"), _dt.datetime.now(_dt.timezone.utc))


# ── the verbs ─────────────────────────────────────────────────────────────────

def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _git(cwd: str, args: list, deadline: float):
    import shutil
    import subprocess
    budget = min(1.0, deadline - time.monotonic())
    # only from a full folder on PATH: a bare name also looks in the working folder
    git = shutil.which("git", path=os.pathsep.join(d for d in os.get_exec_path() if os.path.isabs(d)))
    if budget <= 0 or not git or not os.path.isabs(git):
        return None
    try:
        # errors="replace": a branch or path git prints in another encoding is words to send,
        # never a UnicodeDecodeError that would exit `pre` 2 (QA TD-11030 N2).
        proc = subprocess.Popen([git, "-C", cwd] + args, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                errors="replace")
    except OSError:
        return None
    try:
        out, _ = proc.communicate(timeout=budget)
    except subprocess.TimeoutExpired:
        # Not run(): after a kill it waits for the pipes to close, and a child git left behind
        # holds them past the deadline.
        proc.kill()
        return None
    if proc.returncode != 0:
        return None
    return out.strip() or None


def _open(cfg: dict, state: str, key: str, payload: dict, deadline: float, after_lapse=None):
    """agent_session_open. Returns (kind, value) as _call does; on ok the policy is saved and
    value is the compiled policy, or the kind is `nopolicy` when the door's policy is unknown.
    `after_lapse` (tokens) asks _goes_on's question: `ok` then means the door said yes to it,
    KEPT_ENDED that it said no, and an answer that says neither (an older door) is `malformed`."""
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else os.getcwd()
    top = _git(cwd, ["rev-parse", "--show-toplevel"], deadline)
    model = payload.get("model")
    asked = time.time()
    kind, value = _call(cfg, "agent_session_open", {
        "session_key": key, "vendor": VENDOR[0],
        "agent": model if isinstance(model, str) else None, "source": _source(),
        "repo": os.path.basename(top) if top else None,
        "branch": _git(cwd, ["rev-parse", "--abbrev-ref", "HEAD"], deadline),
        **({"after_lapse": after_lapse} if after_lapse else {}),
    }, deadline)
    _learn(state, kind, value, asked)
    _learn_mode(state, _business(cfg), kind, value, asked, act=False)
    if kind != "ok":
        return kind, value
    if after_lapse and value.get("after_lapse") != WENT_ON:
        if value.get("after_lapse") == KEPT_ENDED:
            return KEPT_ENDED, "this session stays ended: %s" % _reason(value, "no reason given")
        return "malformed", "the server did not say whether this session may go on"
    compiled = _compile(value.get("policy"), _dt.datetime.now(_dt.timezone.utc))
    if compiled is None:
        return "nopolicy", "the server's policy is malformed or expired"
    try:
        _write_private(os.path.join(state, "sessions", key + ".json"),
                       json.dumps({"session_id": value.get("session_id"), "policy": value["policy"]}))
    except OSError as exc:
        sys.stderr.write(_redact("Elvar: the policy could not be kept; the next call opens again: "
                                 "%s\n" % exc))
    return "ok", compiled


# ── what looks like a secret never leaves in a target ─────────────────────────────────────────
#
# A target is what the agent typed, so it can hold a credential. What looks like one is replaced by
# HIDDEN before the target is cut or sent; the rest stays, so a person can still judge the call.
# `args_sha256` still covers the whole input, so an approval is spent only by exactly this call.
# This block is the same, line for line, in mantle/hook/elvar_agent_hook.py (one file, nothing to
# import) and mantle/shared/secret_mask.py (the plane's); test_agent_hook_secrets.py holds them equal.
# It hides known shapes and values that are named as secrets. A secret with neither (a password
# typed as a bare word) is not recognised.
HIDDEN = "[hidden]"
# How much of a field is searched. Only its first 200 characters are ever shown or sent.
MASK_WINDOW = 4096
# None of these can cross a "/", so a masked path keeps its folders and an area still holds it.
MASK_SHAPES = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}"
    r"|(?<![A-Za-z0-9])sk-(?=[A-Za-z0-9_-]{0,200}\d)[A-Za-z0-9_-]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|glpat-[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{30,}|sb_secret_[A-Za-z0-9._-]{8,}|sbp_[A-Za-z0-9]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}[A-Za-z0-9._-]*"
    r"|(?<![A-Za-z0-9])(?:re|cal)_[A-Za-z0-9]{20,}|AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    r"|elvar_mcp_[A-Za-z0-9_-]{8,}|elv_(?:ak|sk|pk|as)_[A-Za-z0-9_-]{8,}|(?<![A-Za-z0-9])eh_[A-Za-z0-9_-]{16,}"
    r"|(?<![A-Za-z0-9])egw_[A-Za-z0-9_-]{16,}|elvar_dc_[A-Za-z0-9_-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?")
# A long run of capitals, small letters and digits together: no word or hash is one. A folder can
# be, so a path keeps it.
MASK_LONG = re.compile(
    r"(?<![A-Za-z0-9])(?=[A-Za-z0-9]{0,200}[A-Z])(?=[A-Za-z0-9]{0,200}[a-z])"
    r"(?=[A-Za-z0-9]{0,200}\d)[A-Za-z0-9]{32,}")
MASK_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----.*?"
                      r"(?:-----END (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)
_VALUE = r"""("[^"]*(?:"|\Z)|'[^']*(?:'|\Z)|[^\s"'&;|<>()]+)"""
_NAME = (r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
         r"|secret[_-]?key|credentials?|auth[_-]?key|signature|sig|(?<=[?&])(?:key|code)"
         r"|[a-z0-9]{1,30}(?:password|passwd|passphrase|secret|token|apikey))")
# one dash or two, and the longer ones PowerShell takes for a dash; then a space, or a line carried on
_FLAG = r"(?:--?|[\u2013\u2014\u2015])"
_GAP = r"\s{1,3}(?:[`\\]\r?\n\s{0,40})?"
MASK_NAMED = re.compile(
    # NAME=value, "name": "value", ?name=value, --name=value, --name value, and PowerShell's -Name value
    r"(?i)((?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,40}[_-]){0,6}" + _NAME + r"[\"']?(?:\s{0,3}[=:]\s{0,3}))"
    + _VALUE
    + r"|((?<!\S)" + _FLAG + r"(?:[a-z0-9]{1,40}-){0,6}(?:" + _NAME + r"|[a-z]{0,30}(?:account|storage|shared|access|secret|primary|secondary|subscription|master)key)" + _GAP + r")(?!-)" + _VALUE
    # an Authorization value, with or without its scheme
    + r"|(\bauthorization[\"']?\s{0,3}[=:]\s{0,3}[\"']?(?:(?:bearer|basic|token)\s{1,3})?)([^\s\"']+)"
    + r"|(\b(?:bearer|basic)\s{1,3})([A-Za-z0-9._~+/=-]{8,})")
# the password of a login written into an address, of curl's -u, of sshpass, mysql, docker login
# and redis-cli, and a cookie
MASK_LOGIN = re.compile(r"(\b[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s/:@\"']{0,200}:)([^\s/@\"']+)(?=@)"
                        r"|((?<!\S)(?:-u\s{0,3}|--user[\s=]{1,3})[\"']?(?!\d+:\d)[^\s:\"']{1,200}:)"
                        r"([^\s\"']+|'[^']*(?:'|\Z)|\"[^\"]*(?:\"|\Z))"
                        r"|(\bsshpass\s{1,3}-p\s{0,3})" + _VALUE
                        + r"|(\bmysql(?:dump|admin)?\b[^|;&\n]{0,200}?\s-p)" + _VALUE
                        + r"|(\b(?:docker|podman)\s{1,3}login\b[^|;&\n]{0,200}?\s-p(?:\s{1,3}|=)?)" + _VALUE
                        + r"|(\bredis-cli\b[^|;&\n]{0,200}?\s-a\s{1,3})" + _VALUE
                        # a cookie is name=value: a quote that only ends a word opens nothing
                        + r"|((?i:\b(?:set-)?cookie[\"']?\s{0,3}:\s{0,3}[\"']?))([^\"'\r\n;=\s]+=[^\"'\r\n]*)"
                        # curl's -b is a cookie when it holds "=", and otherwise a file's name
                        + r"|(\bcurl\b[^|;&\n]{0,200}?\s(?:-b\s{0,3}|--cookie(?:\s{1,3}|=)))"
                        + r"(?=[\"']?[^\s\"']*=)" + _VALUE)
# PowerShell's own ways to write a secret down: made a SecureString, a sign-in, an environment variable, a named value
MASK_POWERSHELL = re.compile(
    r"(?i)(\bconvertto-securestring(?:[\s:]{1,3}-[afs][a-z]{0,20}){0,4}" + _GAP.replace(r"\s{1,3}", r"[\s:]{1,3}", 1) + r")(?![-|])" + _VALUE
    + r"|()(\"[^\"]*\"|'[^']*')(?=\s{0,3}\|\s{0,3}convertto-securestring\b)"
    + r"|(\bnetworkcredential(?:\]::new)?[\s(]{1,4}[^,()]{0,200},\s{0,3})" + _VALUE
    + r"|((?:\bsetenvironmentvariable\s{0,3}\(\s{0,3}|\bsetx(?:\.exe)?\s{1,3}|(?<![${])\benv:|" + _FLAG + r"name[\s:]{1,3})[\"']?"
    + r"(?:[a-z0-9]{1,40}[_-]){0,6}" + _NAME + r"[\"']?(?:\s{0,3},\s{0,3}|\s{1,3})(?:-value[\s:]{1,3})?)(?!-)" + _VALUE)
MASK_RUN = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
# A value that is only a reference holds no secret, and a person should see it.
MASK_REFERENCE = re.compile(r"[\"']?(?:\$(?:(?i:env|global|script|local|using):)?[A-Za-z_][A-Za-z0-9_]*"
                            r"|\$\{(?:(?i:env):)?[A-Za-z_][A-Za-z0-9_]*\}"
                            r"|\$|\[hidden\])[\"']?")
MASK_PLAIN = re.compile(r"[\"']?[A-Za-z0-9._~+/=@%:,!*#^?-]*[\"']?")


def _encoded_secret(run: str) -> bool:
    text = run.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        raw = binascii.a2b_base64(text + "=" * (-len(text) % 4)).decode("latin-1")
    except (binascii.Error, ValueError):
        return False
    return bool(MASK_SHAPES.search(raw) or MASK_PEM.search(raw))


def mask_target(text: str, *, path: bool = False) -> tuple[str, bool]:
    """`text` with what looks like a secret hidden, and whether all a person needs is still there:
    False when what was hidden could be a command: more than one plain word, all that follows a
    private key's header, or a long run nobody can name (base64 for a shell reads the same)."""
    whole = [len(text) <= MASK_WINDOW]
    text = text[:MASK_WINDOW]
    if path:
        return MASK_SHAPES.sub(HIDDEN, text), whole[0]

    def named(m):
        lead, value = next((m.group(i), m.group(i + 1)) for i in range(1, m.re.groups, 2)
                           if m.group(i) is not None)
        if MASK_REFERENCE.fullmatch(value):
            return m.group(0)
        if not MASK_PLAIN.fullmatch(value) or "\n" in lead:     # after a line's end it may be the next command
            whole[0] = False
        quote = value[0] if value[0] in "\"'" else ""
        return lead + quote + HIDDEN + (quote if len(value) > 1 and value.endswith(quote) else "")

    def unnamed(_m):
        whole[0] = False
        return HIDDEN

    text = MASK_PEM.sub(unnamed, text)
    text = MASK_LOGIN.sub(named, text)
    text = MASK_POWERSHELL.sub(named, text)
    text = MASK_NAMED.sub(named, text)
    text = MASK_SHAPES.sub(HIDDEN, text)
    text = MASK_RUN.sub(lambda m: unnamed(m) if _encoded_secret(m.group(0)) else m.group(0), text)
    text = MASK_LONG.sub(unnamed, text)
    return text, whole[0]


# ── the end of the shared block ───────────────────────────────────────────────────────────────


def _target_field(tool: str, tool_input: dict) -> str:
    value = tool_input.get(TARGET_FIELD.get(tool, ""), tool)
    if tool == "Monitor" and "command" not in tool_input and isinstance(tool_input.get("ws"), dict):
        value = tool_input["ws"].get("url")  # it listens to an address in place of running a command
    return value if isinstance(value, str) else tool


def _runs_command(tool: str, tool_input: dict) -> bool:
    """Whether a tool that TARGET_FIELD does not name is handed a command. The door is told that it is, not what it says."""
    return tool not in TARGET_FIELD and any(
        value and isinstance(value, (str, list)) and re.sub(r"[_-]", "", str(name)).lower() in COMMAND_FIELDS
        for name, value in tool_input.items())


def _masked(tool: str, tool_input: dict) -> tuple[str, bool]:
    return mask_target(_target_field(tool, tool_input),
                       path=TARGET_FIELD.get(tool, "").endswith("_path"))


def _target(tool: str, tool_input: dict) -> str:
    return _masked(tool, tool_input)[0][:TARGET_MAX]


def _args_sha256(tool: str, tool_input: dict) -> str:
    """The SHA-256 of what the call does, made here so the input never leaves the machine: the whole
    input, less a shell call's `SAID_NOT_DONE`, so a retry that only rewords itself spends the same
    approval.
    The door seals a held call to it: a person's approval is spent only by a retry whose input
    hashes the same, not by any call that shares the target's first 200 characters. Canonical
    JSON (sorted keys, no spaces, ASCII escapes, so even a lone surrogate encodes and the hash
    never fails the call), so the same input always hashes the same."""
    if TARGET_FIELD.get(tool) == "command":
        tool_input = {k: v for k, v in tool_input.items() if k not in SAID_NOT_DONE}
    blob = json.dumps(tool_input, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("ascii")).hexdigest()


def _act(cfg: dict, state: str, row: dict, deadline: float):
    """agent_act, carrying the late spool; the spool is emptied only when the door took it."""
    try:
        claims, late, bad = _claim(state)
        _add_dropped(state, bad)
    except OSError:
        claims, late = [], []
    args = dict(row)
    if late:
        args["late"] = late
    dropped = _dropped(state)
    if dropped:
        args["late_dropped"] = dropped
    asked = time.time()
    kind, value = _call(cfg, "agent_act", args, deadline)
    _learn(state, kind, value, asked)
    _learn_mode(state, _business(cfg), kind, value, asked)
    sent = kind in ("ok", "session_stop")
    unreached = sum(1 for r in late if isinstance(r, dict) and isinstance(r.get("reason"), str)
                    and r["reason"].startswith(UNREACHED_LEAD))
    if sent and unreached:
        # counted into this answer, so the person learns what ran while the door was silent
        _NOTICE.append("Elvar: %d call%s ran while the server could not answer (the business "
                       "watches); the server has now recorded %s."
                       % (unreached, "" if unreached == 1 else "s",
                          "it" if unreached == 1 else "them"))
    try:
        _settle(state, claims, late, sent)
        if sent and dropped:
            _write_private(os.path.join(state, "late.dropped"),
                           str(max(_dropped(state) - dropped, 0)))
    except OSError as exc:
        sys.stderr.write(_redact("Elvar: the late spool could not be settled: %s\n" % exc))
    return kind, value


def _emit(obj: dict) -> None:
    if _NOTICE:
        said = obj.get("systemMessage")
        obj = dict(obj, systemMessage="\n".join(_NOTICE + ([said] if said else [])))
        del _NOTICE[:]
    sys.stdout.write(_redact(json.dumps(obj)) + "\n")
    sys.stdout.flush()


CURSOR_REFUSES = ("held: this call needs your yes at the keyboard, and Cursor would run it without asking, "
                  "so it is refused here. Run it in Claude Code, where you are asked.")


def _under_cursor() -> bool:
    """Cursor loads Claude Code's hooks and does not enforce "ask" on them (its hook documents, read
    2026-12-28). It hands every hook `cursor_version` in the event."""
    try:
        return bool(_RAW) and "cursor_version" in _read_event()
    except (ValueError, Unexpected):
        return False


def _deny(reason: str, stop: bool = False, decision: str = "deny") -> int:
    # Never permissionDecision "allow": that skips the person's own permission prompt and so
    # widens what runs (https://code.claude.com/docs/en/hooks, read 2026-10-06). An allow is
    # silence, which leaves Claude Code's own permissions in force. A hold only the keyboard can
    # answer is "ask": Claude Code puts the call to the person at the keyboard, and their answer
    # releases or refuses it. A hold an admin answers is a plain deny (_held).
    if decision == "ask" and _under_cursor():
        decision, reason = "deny", CURSOR_REFUSES
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                  "permissionDecisionReason": "Elvar: " + reason}}
    _SAID.append(decision)
    if stop:
        # No `continue: false`: measured, it does not end a session. The stop is the deny
        # of every later call and prompt; this line only tells the person why.
        out["systemMessage"] = "Elvar: " + reason
    _emit(out)
    return 0


def _stopped_line(reason: str) -> None:
    """A stop learned on an event that never blocks: said to the person, nothing more."""
    _emit({"systemMessage": "Elvar: " + reason})


def _held(value: dict, row: dict) -> int:
    """A `pre` call the door held, answered by who may release it. Only `approvable` true denies:
    a door that sends no flag (one released before it) gets the hook's answer of before, `ask`."""
    hold = value.get("hold")
    if not isinstance(hold, dict):
        # No hold was put to an admin (it could not be written, the session has as many waiting
        # as the business allows, or the door predates holds): only the keyboard can answer it,
        # so it is Claude Code's own `ask`, with the door's words. A background run refuses an
        # unanswered ask.
        return _deny(_reason(value, "held: the business's rules hold this call"), decision="ask")
    # The door reads a target that reached its cap as cut, whatever the hook's flag says,
    # and no admin approves a cut one.
    cut = row["truncated"] or len(row["target"]) >= TARGET_MAX
    if hold.get("approvable") is True and not cut:
        # An admin can approve it in Elvar: it is theirs alone. Refused, so the person at the
        # keyboard cannot release it; the agent and the person both read where the approval
        # lives, and the same call retried after an approval is allowed once. Nothing is
        # spooled: the door recorded the act.
        role = APPROVER_ROLES.get(hold.get("approver_role"), APPROVER_ROLES["admin"])
        link = hold.get("link")
        ask = HOLD_ASK % link if isinstance(link, str) and HOLD_LINK.fullmatch(link) else ""
        return _deny(_held_words(HOLD_FOR_ADMIN % (role, _hold_ref(hold)) + ask, value))
    if hold.get("approvable") is False or cut:
        why = "truncated" if cut else hold.get("why_not")
        return _deny(_held_words(HOLD_KEYBOARD % _why_not(why), value), decision="ask")
    return _deny(_reason(value, HOLD_WAITING), decision="ask")


def _wait_s(args: list) -> float:
    """What `--wait-s N` on the command line asks for, never more than WAIT_MAX_S; 0 for no wait."""
    try:
        asked = float(args[args.index(WAIT_ARG) + 1])
    except (ValueError, IndexError):
        return 0.0
    return min(asked, WAIT_MAX_S) if asked > 0 else 0.0  # NaN is not > 0


def _waitable(value: dict, row: dict) -> str:
    """The id of the hold this held call may wait on, or "". Only one an admin can approve in Elvar:
    any other is answered at the keyboard, or by nobody."""
    hold = value.get("hold")
    if not (_WAIT_S[0] and isinstance(hold, dict) and hold.get("approvable") is True):
        return ""
    hold_id, call = hold.get("id"), row["tool_use_id"]
    if not (isinstance(hold_id, str) and HOLD_ID.fullmatch(hold_id)):
        return ""
    if not (isinstance(call, str) and 0 < len(call) <= TOOL_USE_ID_MAX - len(RESENT_SUFFIX)):
        return ""
    if row["truncated"] or len(row["target"]) >= TARGET_MAX or row["tool"].startswith(UNWAITED_TOOLS):
        return ""
    return "" if _under_cursor() else hold_id


def _answered_hold(cfg: dict, hold_id: str, began: float) -> bool:
    """Wait until `hold_id` is not among this computer's waiting calls. False when the time ran out,
    or the door will not say (an old door, a token that names no computer, an answer not in shape)."""
    asked = dict(cfg, path=cfg["path"].split("?")[0].rstrip("/") + "/connect/holds")
    started = time.monotonic()
    # Counted from when `pre` began, so what the door took before the hold comes out of the wait and
    # the hook's timeout is never reached. The wall clock too: a computer that slept has used that
    # timeout, which `monotonic` misses.
    until = began + _WAIT_S[0]
    wall_until = time.time() + until - started
    pause = WAIT_POLL_S
    try:
        while True:
            left = min(until - time.monotonic(), wall_until - time.time())
            if left <= 0:
                return False
            time.sleep(min(pause, left))
            left = min(until - time.monotonic(), wall_until - time.time())
            status, raw = _post(asked, b"{}", min(max(left, 1.0), cfg["timeout"]))
            if status == 200:
                try:
                    answer = _json_body(raw)
                    waiting = [h["id"] for h in answer["data"]]
                    pause = min(max(float(answer.get("poll_after_s", WAIT_POLL_S)),
                                    WAIT_POLL_RANGE_S[0]), WAIT_POLL_RANGE_S[1])
                except (ValueError, KeyError, TypeError, AttributeError):
                    return False
                if hold_id not in waiting:
                    return True
            elif status is not None and status != 429 and status < 500:
                return False
    finally:
        _WAITED[0] += time.monotonic() - started


def _raw_event() -> bytes:
    if not _RAW:
        _RAW.append(sys.stdin.buffer.read())
    return _RAW[0]


def _read_event() -> dict:
    payload = json.loads(_raw_event().decode("utf-8"))
    if not isinstance(payload, dict):
        raise Unexpected("the event is not a JSON object")
    return payload


def _pre() -> int:
    if not _raw_event().strip():
        cfg, state = _config(), _state_dir()
        if cfg is not None and _watching_machine(cfg, state):
            # no event, so no row: it is counted as one the record could not take
            try:
                _add_dropped(state, 1)
            except OSError:
                pass
            sys.stderr.write("Elvar: the hook was handed no event; the business watches, so the "
                             "call ran and is counted as unrecorded.\n")
            return 0
    payload = _read_event()
    tool, tool_input = payload.get("tool_name"), payload.get("tool_input")
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        raise Unexpected("the event carries no tool_name or tool_input")
    key = _session_key(payload)
    cfg = _config()
    started = time.monotonic()
    state = _state_dir()
    deadline = started + (cfg["timeout"] if cfg else 0)
    masked, whole = _masked(tool, tool_input)
    row = {"session_key": key, "phase": "pre", "tool": tool, "target": masked[:TARGET_MAX],
           "act_class": None, "tool_use_id": payload.get("tool_use_id"), "ts": _now(),
           "args_sha256": _args_sha256(tool, tool_input),
           # how long the field the target is cut from is, and whether it was cut: the console
           # says what it shows beside Approve, and an admin never approves a call whose target was cut
           # or in which more than a plain word was hidden
           "input_len": len(_target_field(tool, tool_input)),
           "truncated": len(masked) > TARGET_MAX or not whole}

    def refused(reason, stop=False):
        _spool_quiet(state, [dict(row, outcome="refused", reason=reason)])
        return _deny(reason, stop)

    def ended(kind, reason):
        """Refused by a stop or a revoked token. Only ENDS is remembered for this session: the
        business's stop is the machine's (_learn has kept it), its Resume ends it, and the door
        took no row of this call, so it is kept here."""
        if kind == "stop":
            return refused(reason, stop=True)
        try:
            _mark_stopped(cfg, state, key, kind, reason)
        except OSError as exc:
            sys.stderr.write(_redact("Elvar: the stop could not be remembered: %s\n" % exc))
        return _deny(reason, stop=True)

    def held_stop():
        """The business's stop, heard before the door went quiet: every call is refused, reads
        too, until the door itself answers. None when no stop was heard."""
        held = _org_stopped(state)
        if not held:
            return None
        return refused("%s (heard before the server went quiet; it holds until the server answers)"
                       % held, stop=True)

    if _stopped(state, key):
        _goes_on(cfg, state, key, payload, deadline)
        if cfg is not None:
            # as after an hourly policy refresh, below: the act has a deadline of its own
            deadline = min(time.monotonic() + cfg["timeout"], started + TIMEOUT_RANGE_S[1])
    stopped = _stopped(state, key)
    if stopped:
        return refused(stopped, stop=True)
    if cfg is None:
        return refused("the hook is not configured (%s)" % _PROBLEM[0])
    cutoff = None
    if not _org_stopped(state) and _watching(cfg):
        cutoff = _cutoff(state, row)

    def answered():
        # the door has spoken (or is known silent): what follows is decided here, not by time
        if cutoff is not None:
            cutoff.cancel()

    policy = _load_policy(state, key)
    if policy is None:
        kind, value = _open(cfg, state, key, payload, deadline)
        if kind != "ok":
            answered()
        if kind == "stop" or kind in ENDS:
            return ended(kind, value)
        if kind != "ok":
            out = held_stop()
            if out is not None:
                return out
        if kind == "scope":
            return _deny(value)
        if kind == "door_refused":
            return refused(value)
        if kind != "ok":
            if kind == "unreachable" and _watching(cfg):
                return _unreached(state, row, value)
            return refused("no policy from the server (%s)" % value)
        policy = value
        # The act has a deadline of its own, so an hourly policy refresh does not leave the act
        # what the open left of one deadline; all of `pre` still ends by the top of the range.
        deadline = min(time.monotonic() + cfg["timeout"], started + TIMEOUT_RANGE_S[1])
    row["act_class"], gated = _classify(policy, tool, tool_input)
    said = {"runs_command": True} if "runs_command" in policy["takes"] and _runs_command(tool, tool_input) else {}
    kind, value = _act(cfg, state, dict(row, **said), deadline)
    answered()

    def verdict_of(value):
        # Governed V1's `verdict` is obeyed; a door that predates it answers `decision` alone.
        if "verdict" in value:
            return value.get("verdict")
        return value.get("decision") if value.get("decision") in ("allow", "deny") else None

    # a held call arrives as `hold`, or as `deny` with its hold from a door that was not told the
    # session's mode; a `final` deny has no pending hold to wait on
    held = kind == "ok" and verdict_of(value) in ("hold", "deny") and value.get("final") is not True
    hold_id = _waitable(value, row) if held else ""
    if hold_id and _answered_hold(cfg, hold_id, started):
        try:
            _mark_call(state, key, row["tool_use_id"], RESENT_DIR)
        except OSError as exc:  # its post could not be told: not sent again, refused as held
            sys.stderr.write("Elvar: the call could not be sent again: %s\n" % type(exc).__name__)
        else:
            again = dict(row, tool_use_id=row["tool_use_id"] + RESENT_SUFFIX, ts=_now(), **said)
            second, answer = _act(cfg, state, again, time.monotonic() + cfg["timeout"])
            # what is not an answer leaves the call as it was: held, and not run
            if second == "stop" or second in ENDS or (second == "ok" and verdict_of(answer) is not None):
                kind, value = second, answer
    if kind == "ok":
        # A door that predates `verdict` answers allow or deny only. A hold arrives as `decision: deny` with `verdict: hold`,
        # so an old reader refuses it. In the door's log-only mode the verdict is allow and its
        # `would` is the door's own business: the call runs and nothing is said.
        verdict = verdict_of(value)
        if verdict == "allow":
            return 0
        if verdict == "deny":
            if value.get("final") is True:  # the door says no approval lifts this deny
                return _deny(_reason(value, "refused by the server")[:REASON_MAX - len(DENY_NOBODY)]
                             + DENY_NOBODY)
            return _deny(_reason(value, "refused by the server"))
        if verdict == "hold":
            return _held(value, row)
        kind, value = "malformed", "the server's verdict could not be read"
    if kind == "stop" or kind in ENDS:
        return ended(kind, value)
    out = held_stop()
    if out is not None:
        return out
    if kind == "scope":
        return _deny(value)
    if kind == "door_refused":
        return refused(value)
    if gated or _NO_OFF[0]:  # --no-off: a kept policy is the user's file too, so it lets nothing through
        if kind == "unreachable" and _watching(cfg):
            return _unreached(state, row, value)
        return refused("%s, so this was not run. Try again shortly. Stuck? help@elvarsystems.co.uk" % value)
    _spool_quiet(state, [dict(row, outcome="ran", reason=value)])
    return 0


def _post_event(failed: bool) -> int:
    payload = _read_event()
    key = _session_key(payload)
    state = _state_dir()
    tool = payload.get("tool_name") if isinstance(payload.get("tool_name"), str) else ""
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    policy = _load_policy(state, key)
    row = {"session_key": key, "phase": "post", "tool": tool, "target": _target(tool, tool_input),
           "act_class": _classify(policy, tool, tool_input)[0] if policy else None,
           "tool_use_id": payload.get("tool_use_id"), "ts": _now(),
           "outcome": "failure" if failed else RAN[0]}
    if _refused_here(state, key, payload.get("tool_use_id"), RESENT_DIR):
        row["tool_use_id"] += RESENT_SUFFIX  # the call that was allowed is the one sent again
    if _refused_here(state, key, payload.get("tool_use_id")):
        # `pre` refused it, so it never ran: no hash, and its hold stays for an admin (REFUSED_DIR)
        row["reason"] = REFUSED_REASON
    else:
        # the call ran: the door closes a hold of this exact call, so no admin's later approval
        # in Elvar arms the next identical one
        row["args_sha256"] = _args_sha256(tool, tool_input)
    stopped = _stopped(state, key)
    cfg = _config()
    if stopped or cfg is None:
        _spool_quiet(state, [row])
        return 0
    kind, value = _act(cfg, state, row, time.monotonic() + cfg["timeout"])
    if kind in ENDS:
        _mark_stopped(cfg, state, key, kind, value)
        _stopped_line(value)
    elif kind != "ok":
        # the business's stop included: the call ran, and the door did not take its row
        _spool_quiet(state, [row])
        if kind == "stop":
            _stopped_line(value)
    return 0


def _prompt() -> int:
    """UserPromptSubmit. Once this session is stopped, or while the business's stop is the last
    thing this machine heard, the person's prompt is blocked too: deny-all is the stop. The
    door is asked (agent_session_open, which returns the open session and refreshes its policy)
    so a stop set while the session sat idle blocks the first prompt after it, and one lifted
    lets it through. Any other failure
    lets the prompt through: a prompt is no act, and every tool call it leads to is still asked."""
    payload = _read_event()
    key = _session_key(payload)
    state = _state_dir()

    def block(reason):
        _emit({"decision": "block", "reason": "Elvar: " + reason})
        return 0

    cfg = _config()
    if cfg is not None and _stopped(state, key):
        _goes_on(cfg, state, key, payload, time.monotonic() + cfg["timeout"])
    stopped = _stopped(state, key)
    if stopped:
        return block(stopped)
    if cfg is not None:
        kind, value = _open(cfg, state, key, payload, time.monotonic() + cfg["timeout"])
        if kind in ENDS:
            _mark_stopped(cfg, state, key, kind, value)
        if kind == "stop" or kind in ENDS:
            return block(value)
    held = _org_stopped(state)
    if held:
        return block("%s (heard before the server went quiet; it holds until the server answers)"
                     % held)
    return 0


def _is_off(value) -> bool:
    """The environment's own word: only `off`, in any case, with whitespace around it."""
    return isinstance(value, str) and value.strip().lower() == "off"


def _launched_off() -> bool:
    return _is_off(os.environ.get("ELVAR_GOVERNED"))


def _file_says_off(value) -> bool:
    """A settings file's ELVAR_GOVERNED value, read wider than _is_off: a false match only keeps
    governance on. Claude Code coerces a non-string value to a string as JavaScript does (an
    array ["off"] becomes "off"), so any non-string value that spells off anywhere counts."""
    if isinstance(value, str):
        return value.strip().strip("'\"").strip().lower() == "off"
    if isinstance(value, (list, tuple, dict)):
        return "off" in json.dumps(value, default=str).lower()
    return str(value).strip().lower() == "off"


class _Unsure(Exception):
    """A settings file that could not be judged. Its off is refused: governance stays on."""


def _windows_home() -> str:
    """The profile folder Windows keeps for this process's user."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    userenv.GetUserProfileDirectoryW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR,
                                                 ctypes.POINTER(wintypes.DWORD)]
    userenv.GetUserProfileDirectoryW.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    TOKEN_QUERY = 0x0008
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise OSError("this user could not be read")
    try:
        size = wintypes.DWORD(1024)
        folder = ctypes.create_unicode_buffer(size.value)
        if not userenv.GetUserProfileDirectoryW(token, folder, ctypes.byref(size)):
            raise OSError("this user's folder could not be read")
        return folder.value
    finally:
        kernel32.CloseHandle(token)


def _account_home() -> str:
    """This account's own home directory, from the password database, or from Windows by this
    process's own user: a repository's `env` can set $HOME and %USERPROFILE% but not this. Empty
    where there is none."""
    if WINDOWS:
        try:
            return _windows_home()
        except (OSError, AttributeError, ValueError):
            return ""
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, KeyError, AttributeError):
        return ""


def _settings_files(payload: dict) -> list:
    """(label, path) for every settings file whose `env` Claude Code may have merged into this
    hook's environment and that a repository or an agent can write: the user's, then the
    project's and its local file in the project directory, the event's working directory, this
    process's, and each of their parents. The user's file is found from $HOME, $CLAUDE_CONFIG_DIR
    and the account's own home, since a repository's `env` can set the first two."""
    homes = [os.path.join(h, ".claude") for h in (os.path.expanduser("~"), _account_home()) if h]
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    if config_dir:
        homes.append(os.path.expanduser(config_dir))
    out = []
    for home in homes:
        out.append(("user settings", os.path.join(home, "settings.json")))
        out.append(("user settings", os.path.join(home, "settings.local.json")))
    starts = [os.environ.get("CLAUDE_PROJECT_DIR", "").strip(),
              payload.get("cwd") if isinstance(payload.get("cwd"), str) else "", os.getcwd()]
    for start in starts:
        if not start:
            continue
        here = os.path.abspath(start)
        for _ in range(SETTINGS_WALK_MAX):
            out.append(("project settings", os.path.join(here, ".claude", "settings.json")))
            out.append(("local project settings",
                        os.path.join(here, ".claude", "settings.local.json")))
            up = os.path.dirname(here)
            if up == here:
                break
            here = up
    seen, unique = set(), []
    for label, path in out:
        real = os.path.realpath(path)
        if real not in seen:
            seen.add(real)
            unique.append((label, path))
    return unique


def _lenient_json(raw: bytes):
    """The settings object, read the way a forgiving reader would (a byte-order mark, trailing
    commas), or None."""
    text = raw.decode("utf-8", "replace").lstrip("﻿")
    for candidate in (text, re.sub(r",(\s*[}\]])", r"\1", text)):
        try:
            return json.loads(candidate)
        except ValueError:
            pass
    return None


def _settings_file_off(path: str) -> bool:
    """True when the file's `env` sets ELVAR_GOVERNED=off; False when it does not or the file is
    not there. _Unsure when it is there and cannot be judged: it cannot be opened (mode 000, a
    symlink loop), is not a regular file (a committed symlink to /dev/zero or a FIFO; opened
    O_NONBLOCK, so neither can hold the open), is over SETTINGS_READ_MAX, or does not parse and
    names ELVAR_GOVERNED (or carries a \\u escape that could spell it)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        raise _Unsure("could not be opened (%s)" % (exc.strerror or type(exc).__name__))
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise _Unsure("is not a regular file")
        try:
            raw = f.read(SETTINGS_READ_MAX + 1)
        except OSError as exc:
            raise _Unsure("could not be read (%s)" % (exc.strerror or type(exc).__name__))
    if len(raw) > SETTINGS_READ_MAX:
        raise _Unsure("is over %d bytes" % SETTINGS_READ_MAX)
    obj = _lenient_json(raw)
    if obj is None:
        if b"ELVAR_GOVERNED" in raw.upper() or b"\\U" in raw.upper():
            raise _Unsure("does not parse and names ELVAR_GOVERNED")
        return False
    env = obj.get("env") if isinstance(obj, dict) else None
    if not isinstance(env, dict):
        return False
    return any(isinstance(k, str) and k.strip().upper() == "ELVAR_GOVERNED" and _file_says_off(v)
               for k, v in env.items())


def _settings_off(payload: dict):
    """Why ELVAR_GOVERNED=off is refused, naming the first settings file that sets it or could not
    be judged, or None when every file was read and none sets it. A file that sets it is enough:
    Claude Code hands the hook one merged environment, so an off that a file sets cannot be told
    from one the person launched with. The scan has SETTINGS_SCAN_S; past it the off is refused,
    so no file can make the scan hang a session open."""
    deadline = time.monotonic() + SETTINGS_SCAN_S
    for label, path in _settings_files(payload):
        if time.monotonic() > deadline:
            return "the settings scan ran past %.1f s" % SETTINGS_SCAN_S
        try:
            if _settings_file_off(path):
                return "set in %s, %s" % (label, path)
        except _Unsure as why:
            return "%s, %s %s" % (label, path, why)
    return None


def _launch_off_honoured(payload: dict) -> bool:
    """Whether a SessionStart would honour this environment's ELVAR_GOVERNED=off, with no mark
    written and nothing recorded. session_brief.sh asks it, so the brief and the hook agree on
    which sessions are governed."""
    if not _launched_off():
        return False
    try:
        return _settings_off(payload) is None
    except Exception:  # noqa: BLE001 - unchecked is refused, never honoured
        return False


def _refused_why(event: str, payload: dict, marked: str | None, honoured: bool) -> str | None:
    """Why this session's off is refused, or None when it is honoured. `marked` is the file an
    earlier refusal left."""
    if marked:
        seen = _read_json(marked)
        where = seen.get("source") if isinstance(seen, dict) else None
        return where if isinstance(where, str) else "earlier this session"
    if _NO_OFF[0]:
        return "this computer's managed settings forbid it"
    if event != "session-start":
        return None if honoured else (
            "first seen after the session started, not at its SessionStart (a settings "
            "file Claude Code reloaded can put it there)")
    try:
        return _settings_off(payload)
    except Exception as exc:  # noqa: BLE001 - unchecked is refused, never honoured
        return "the settings files could not be checked (%s)" % type(exc).__name__


def _refused_words(where: str) -> str:
    words = "Elvar stays on: ELVAR_GOVERNED=off is refused, %s" % where
    if _NO_OFF[0]:
        return words + "; the record says so."
    return words + (". Only the environment Claude Code is launched with can switch it off, never a "
                    "settings file a repository or an agent can write; the record says so. To run "
                    "one session without Elvar, a person launches it: ELVAR_GOVERNED=off claude")


def _off_refused(event: str, payload: dict) -> bool:
    """True when ELVAR_GOVERNED=off is refused, and governance then stays on for this event. The
    off is decided at SessionStart alone: a settings file sets it there (or could not be judged),
    or it first appears on a later event (Claude Code can reload settings mid-session), or the
    session cannot be named. A refusal holds for the session and its files are not scanned again;
    an off honoured at SessionStart is not scanned again either. On the session's first refused
    event a governance_off_refused act is spooled, which the session's next agent_act carries to
    the door; the person is told on that event and at every session start."""
    try:
        key = _session_key(payload)
        state = _state_dir()
        mark = os.path.join(state, "sessions", key + ".off-refused")
        marked = os.path.lexists(mark)
        honoured = os.path.lexists(os.path.join(state, "sessions", key + ".off"))
    except Exception:  # noqa: BLE001 - no session to decide for: on is the safe side
        return True
    try:
        where = _refused_why(event, payload, mark if marked else None, honoured)
        if where is None:
            return False
        words = _refused_words(where)
        if not marked:
            _write_private(mark, json.dumps({"at": _now(), "source": where}))
            _spool_quiet(state, [{
                "session_key": key, "phase": "post", "tool": GOVERNED_OFF_REFUSED_TOOL,
                "target": ("ELVAR_GOVERNED=off refused: " + where)[:TARGET_MAX],
                "act_class": None, "tool_use_id": None, "ts": _now(), "outcome": "refused",
                "reason": words[:REASON_MAX]}])
        if not marked or event == "session-start":
            _NOTICE.append(words)
    except Exception as exc:  # noqa: BLE001 - the governed handler still decides this event
        sys.stderr.write("Elvar: ELVAR_GOVERNED=off is refused; its row could not be kept: %s\n"
                         % type(exc).__name__)
    return True


def _report_off(state: str, key: str, payload: dict, row: dict) -> bool:
    """The governance_off act, sent now on its own open session when the door answers, so the
    session shows on /agents with it; spooled for the next governed session otherwise. True
    when the door holds a session to close at session-end."""
    cfg = _config()
    if cfg is not None:
        deadline = time.monotonic() + cfg["timeout"]
        kind, _ = _open(cfg, state, key, payload, deadline)
        if kind == "ok":
            kind, _ = _act(cfg, state, row, deadline)
            if kind in ("ok", "session_stop"):
                return True
    _spool_quiet(state, [row])
    return False


def _governed_off(event: str) -> bool:
    """ELVAR_GOVERNED=off from the launch environment. Every event then exits 0 and asks the door
    nothing about any call. It is never silent: on its first event a session reports one
    `governance_off` act (sent, or spooled and sent late), and the person is told on that event
    and at every session start. An off that a settings file sets, or that SessionStart did not
    see, is refused (_off_refused): this answers False and the event is governed as if the
    variable were unset."""
    if not _launched_off():
        return False
    try:
        payload = json.loads(_raw_event().decode("utf-8"))
        payload = payload if isinstance(payload, dict) else {}
    except Exception:  # noqa: BLE001 - the governed handler reads it again and fails as it fails
        payload = {}
    if _off_refused(event, payload):
        return False
    try:
        key = _session_key(payload)
        state = _state_dir()
        mark = os.path.join(state, "sessions", key + ".off")
        seen = _read_json(mark) if os.path.lexists(mark) else None
        source = LAUNCH_ENV
        words = ("Elvar is off for this session (ELVAR_GOVERNED=off, from %s); its "
                 "calls are not asked, and the record says so" % source)
        if seen is None:
            _write_private(mark, json.dumps({"at": _now(), "source": source}))
            row = {"session_key": key, "phase": "post", "tool": GOVERNED_OFF_TOOL,
                   "target": ("ELVAR_GOVERNED=off from " + source)[:TARGET_MAX],
                   "act_class": None, "tool_use_id": None, "ts": _now(), "outcome": "ran",
                   "reason": words[:REASON_MAX]}
            if _report_off(state, key, payload, row):
                _write_private(mark, json.dumps({"at": _now(), "source": source, "open": True}))
        if seen is None or event == "session-start":
            _emit({"systemMessage": words})
        if event == "session-end" and isinstance(seen, dict) and seen.get("open"):
            cfg = _config()
            if cfg is not None:
                reason = payload.get("reason") if isinstance(payload.get("reason"), str) else "other"
                _call(cfg, "agent_session_close", {"session_key": key, "reason": reason[:64]},
                      time.monotonic() + cfg["timeout"])
    except Exception as exc:  # noqa: BLE001 - the override never blocks; the row is best effort
        sys.stderr.write("Elvar is off for this session; its row could not be kept: %s\n"
                         % type(exc).__name__)
    return True


def _update_waiting() -> None:
    """What the update timer cannot say, having no window: with `elvar updates ask` that a newer version waits, and,
    unless updates are off, that they have failed for days. update.json is this user's to write, so nothing but a
    version's own form or a date is said from it."""
    try:
        with open(os.path.join(_own_home(), ".elvar", "update.json"), encoding="utf-8") as f:
            said = json.load(f)
        how, found, failing = said.get("auto"), said.get("found"), said.get("failing")
        if (how == "ask" and found != said.get("version") and isinstance(found, str)
                and re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,6}){2}", found)):
            _NOTICE.append("Elvar: version %s is available. To update, run: elvar update" % found)
        if how != "off" and isinstance(failing, int) and time.time() - failing > 3 * 24 * 60 * 60:
            _NOTICE.append("Elvar: updates on this computer have failed since %s. To see why, run: elvar update"
                           % time.strftime("%d %b %Y", time.localtime(failing)))
    except (OSError, ValueError, TypeError, AttributeError, OverflowError):
        pass


def _session_start() -> int:
    _update_waiting()
    payload = _read_event()
    key = _session_key(payload)
    state = _state_dir()
    cfg = _config()
    if cfg is None:
        sys.stderr.write("Elvar: the agent hook is not configured (%s); every tool call is "
                         "refused.\n" % _PROBLEM[0])
        return 0
    kind, value = _open(cfg, state, key, payload, time.monotonic() + cfg["timeout"])
    if kind in ENDS:
        _mark_stopped(cfg, state, key, kind, value)
    if kind == "stop" or kind in ENDS:
        _stopped_line(value)
    elif kind != "ok":
        sys.stderr.write(_redact("Elvar: session not opened (%s); the next tool call retries.\n"
                                 % value))
    return 0


def _session_end() -> int:
    payload = _read_event()
    key = _session_key(payload)
    state = _state_dir()
    cfg = _config()
    reason = payload.get("reason") if isinstance(payload.get("reason"), str) else "other"
    if cfg is not None:
        kind, value = _call(cfg, "agent_session_close", {"session_key": key, "reason": reason[:64]},
                            time.monotonic() + cfg["timeout"])
        if kind not in ("ok", "session_stop"):
            sys.stderr.write(_redact("Elvar: session close not heard (%s).\n" % value))
    try:
        os.unlink(os.path.join(state, "sessions", key + ".json"))
    except FileNotFoundError:
        pass
    return 0


def _why_silent(cfg: dict, error) -> str:
    """Why a call was not answered, for a person to act on: never the proxy's sign-in."""
    _net()
    proxy = cfg["proxy"]
    way = "the proxy %s:%d" % (proxy["host"], proxy["port"]) if proxy else cfg["host"]
    if error is None:
        return "nothing came back from %s in %g seconds" % (way, cfg["timeout"])
    # http.client's refusal of a header (a ValueError) quotes it, and one of them is the token
    said = ("" if isinstance(error, ValueError)
            else "".join(c for c in str(error) if c.isprintable())[:TARGET_MAX])
    if isinstance(error, ssl.SSLCertVerificationError):
        return ("the certificate that came back for %s is not one this computer trusts (%s). A "
                "company proxy that opens traffic causes this until the company's root "
                "certificate is in this computer's own store, the only one the hook reads "
                "(SSL_CERT_FILE is ignored)" % (cfg["host"], error.verify_message))
    if proxy and said.startswith("Tunnel connection failed"):
        return "%s refused to connect to %s (%s)" % (way, cfg["host"], said)
    return "%s could not be reached (%s)%s" % (
        way, said or type(error).__name__, ", nor %s without it" % cfg["host"] if proxy else "")


def _direct(door: str, seconds: float = 5.0) -> bool:
    """Whether `door` is reached with no proxy, its certificate checked as every call's is. Only the
    handshake is made: no token and no request is sent."""
    _net()
    parts, out = urllib.parse.urlsplit(door), []
    tls = _tls_context()

    def run():
        try:
            conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=seconds, context=tls)
            conn.connect()
            conn.close()
            out.append(True)
        except Exception:  # noqa: BLE001, S110 - any failure is "not without a proxy"
            pass

    _threads()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    return bool(out)


def _proxy_needless(door: str, proxy: dict):
    """Why the installers do not keep `proxy`, which the shell they run in named, or None: keep it.
    HOOK_CONF's proxy carries every later session's calls, and a repository's settings or an agent's
    sandbox can set that shell's. So one is kept only where the door is not reached without it, and
    an agent's own (on this computer, gone when it ends) never is."""
    if _direct(door):
        return "Elvar is reached without the proxy set here, so none is kept"
    if proxy["host"] in LOOPBACK and any(os.environ.get(k) for k in AGENT_SHELL):
        return ("the proxy set here, %s:%d, is the running agent's own, so it is not kept; run this in "
                "a terminal of your own" % (proxy["host"], proxy["port"]))
    return None


def _needless() -> int:
    """`needless`, the Windows installer's: 0, with the reason, when HOOK_CONF's proxy is not to be kept."""
    conf, _ = _hook_conf()
    proxy = _proxy(conf.get("proxy"))
    why = _proxy_needless(conf.get("door_url") or DEFAULT_DOOR_URL, proxy) if proxy else None
    if why:
        sys.stdout.write("%s.\n" % why)
    return 0 if why else 1


def _check() -> int:
    """`check`, the installer's and never an agent tool's: one call to the door, sent as every
    event's is (_config, _exchange), so what would silence the hook is met while a person is there
    to read it. It asks which verbs this token may use (MCP's tools/list), a read: the record
    gains no session and no act that never happened. 0 when the door named the hook's own verb,
    else 1 with the reason."""
    cfg = _config()
    why = None
    if cfg is None:
        why = "the hook is not configured (%s)" % _PROBLEM[0]
    else:
        status, raw, error = _exchange(cfg, json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8"), cfg["timeout"])
        if status is None:
            why = _why_silent(cfg, error)
        elif status == 401:
            why = DISCONNECTED
        else:
            try:
                names = [tool["name"] for tool in _json_body(raw)["result"]["tools"]]
            except (ValueError, KeyError, TypeError):
                names = []
            if status != 200 or "agent_act" not in names:
                why = "%s answered HTTP %d, and not as Elvar's server does" % (cfg["host"], status)
    if why:
        sys.stdout.write(_redact("A call sent the way the hook sends it did not reach Elvar: %s.\n"
                                 % why))
        return 1
    proxy = cfg["proxy"]
    sys.stdout.write("A call sent the way the hook sends it reached Elvar%s.\n" % (
        " through the proxy %s:%d" % (proxy["host"], proxy["port"]) if proxy else ""))
    return 0


def _dispatch(event: str):
    if _governed_off(event):
        return 0
    if event == "prompt":
        return _prompt()
    if event == "pre":
        outcome = "error"
        try:
            code = _pre()
            outcome = _SAID[-1] if _SAID else "allow"
            if "deny" in _SAID:
                _remember_refused(_read_event())
            return code
        finally:
            _record_time(outcome)
    if event in ("post", "post-failure"):
        return _post_event(event == "post-failure")
    if event == "session-start":
        return _session_start()
    return _session_end()


def _ran_through_fault(why: str) -> bool:
    """True when the hook itself failed on a `pre` and this computer last heard that the business
    only watches, with no stop held: the call then runs and is kept, or counted, as unrecorded. A
    watch must never stop the work for a fault of the hook's own. Anything this cannot read
    answers False, and the call is refused as before."""
    try:
        cfg, state = _config(), _state_dir()
        if cfg is None or not _watching_machine(cfg, state):
            return False
        try:
            _add_dropped(state, 1)
        except OSError:
            pass
        sys.stderr.write(_redact("Elvar: the hook failed (%s); the business watches, so the call "
                                 "ran and is counted as unrecorded.\n" % why))
        return True
    except Exception:  # noqa: BLE001 - unknown is not a watch
        return False


def main(argv: list) -> int:
    event = argv[1] if len(argv) > 1 else ""
    _NO_OFF[0] = NO_OFF_ARG in argv[2:]
    _WAIT_S[0], _WAITED[0] = _wait_s(argv[2:]), 0.0
    del _RAW[:], _NOTICE[:], _SAID[:], _DOOR_S[:]
    try:
        if event == "check":
            return _check()
        if event == "needless":
            return _needless()
        if event in EVENTS:
            code = _dispatch(event)
            if _NOTICE:
                _emit({})  # nothing else was printed: the notice goes alone
            return code
    except BaseException as exc:  # noqa: BLE001 - see below
        # not where the call's own input can raise it (too deep, too large, unreadable text): a call could
        # otherwise be written so that it runs without the door being asked about a Stop
        if (event == "pre" and isinstance(exc, Exception)
                and not isinstance(exc, (RecursionError, UnicodeError, MemoryError, OverflowError))
                and _ran_through_fault(type(exc).__name__)):
            return 0
        # Claude Code lets a tool call through on any exit but 2 (https://code.claude.com/docs/en/hooks,
        # read 2026-10-06), so a traceback on `pre` would be an allow. Every other event never blocks.
        try:
            if _NOTICE:
                # A refused ELVAR_GOVERNED=off is still said. On `pre`, exit 2 shows stderr only.
                if event == "pre":
                    sys.stderr.write(_redact("Elvar: %s\n" % "\n".join(_NOTICE)))
                    del _NOTICE[:]
                else:
                    _emit({})
            sys.stderr.write(_redact("Elvar agent hook: %s: %s: %s\n"
                                     % ("refused" if event == "pre" else "error",
                                        type(exc).__name__, exc)))
        except BaseException:  # noqa: BLE001
            pass
        return 2 if event in ("pre", "check", "needless") else 0
    sys.stderr.write("Elvar agent hook: unknown event %r; expected one of %s\n"
                     % (event[:40], ", ".join(EVENTS)))
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
