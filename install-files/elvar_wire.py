#!/usr/bin/env python3
"""elvar_wire: find the agent tools on this machine and wire each one Elvar can govern or reach.

    python3 elvar_wire.py wire      [--dry-run]   wire what can be wired, then the summary
    python3 elvar_wire.py unwire    [--dry-run]   take every Elvar entry out again
    python3 elvar_wire.py status                  the summary alone; nothing is written
    ... --only <tool>                             wire, unwire or report that one tool alone
                                                  (its id: kimi, mimo, codex, cursor, ...)
    ... --refresh                                 with wire: only the tools whose settings name the
                                                  script's files already, and not the desktop app's
                                                  program. The others are reported and left as they are
    python3 elvar_wire.py uses      [--only ...]  no output: exit 0 when there is such a tool, else 1
    ... --json                                    each tool found, one JSON line on stdout: `id`,
                                                  `name`, `state` (cooperating, connected, off, cannot
                                                  or unknown), `gives` (cooperating or connected: what
                                                  wiring it gives) and `why`. The summary goes to stderr
    ... --program <elvar-hook>                    the desktop app's: every entry names that one
                                                  program by its full path, and no Python

The `elvar` CLI (and elvar.ps1 on Windows) runs this after connecting; the person never needs
to. macOS, Linux and Windows; stdlib only, Python 3.9 or later. Per tool:

  Claude Code     cooperating, by the hook. macOS and Linux: install.sh puts it in
                  ~/.claude/settings.json and this file only reports it. Windows, and the desktop app
                  on every system: this file puts it there, once this machine is connected. On Windows
                  each entry starts the program itself, no shell.
  Kimi Code       cooperating: $KIMI_CODE_HOME/config.toml (~/.kimi-code), `[[hooks]]` entries that run
                  elvar_harness.py on each event, in a marked block. Once this machine is connected.
  MiMo Code       cooperating: $XDG_CONFIG_HOME/mimocode/mimocode.jsonc (~/.config/mimocode), a
                  `plugin` entry naming elvar_mimo_plugin.js. Once this machine is connected.
                  (Both adapters ask the same decision core as the Claude Code hook.
                  On Windows they are not built yet: seen, not connected.)
  Cursor          ~/.cursor/mcp.json                      `mcpServers.elvar`
  Codex CLI       $CODEX_HOME/config.toml (~/.codex)      `[mcp_servers.elvar]`, in a marked block. And on
                  macOS and Linux, cooperating: hooks.json beside it, entries that run elvar_harness.py
                  on each event, once this machine is connected. Codex runs none of them until the
                  person trusts them there (/hooks), so until then it is said to be connected, no more.
  Gemini CLI      ~/.gemini/settings.json                 `mcpServers.elvar`
  Claude Desktop  macOS ~/Library/Application Support/Claude/claude_desktop_config.json,
                  Windows %APPDATA%\\Claude\\claude_desktop_config.json   `mcpServers.elvar`.
                  Linux has no official build: seen, not connected.
  others          Windsurf, VS Code, Zed, opencode, Aider, Goose: seen, not connected.

Each MCP entry starts elvar_mcp_bridge.py over stdio. No config ever holds the token: the bridge
reads it from the 0600 token file, so the token's only reference is that file.

A config is wired only where its tool's own folder already exists (the tool made it), never
through a symlink, never over a server named `elvar` that is not Elvar's bridge, and never when
the file cannot be read as its format. Before a file is changed it is copied to
`<file>.elvar-backup-<UTC time>`. Running it again changes nothing that is already right.
`~/.elvar/wired.json` (0600) remembers what was written, so `unwire` puts back the very bytes
that were there before when nobody has edited the file since; otherwise it takes out only the
Elvar entry (with a fresh backup).
"""
from __future__ import annotations

import argparse
import contextlib
import glob
import hashlib
import importlib.util
import json
import ntpath
import os
import shutil
import subprocess
import sys
import time


def _beside(name):
    """A module from this file's own folder, by path: `-I` keeps every folder off the import path."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError("%s is not beside elvar_wire.py" % path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


edits = _beside("elvar_wire_edits")
LABEL = 16


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def system_python() -> str:
    """The interpreter an MCP entry names: this Python's own install, never a virtual
    environment's copy, which goes when the environment is deleted (and is not the person's
    system Python a desktop app can rely on)."""
    if sys.prefix != sys.base_prefix:
        if os.name == "nt":
            cands = [os.path.join(sys.base_prefix, "python.exe")]
        else:
            cands = [os.path.join(sys.base_prefix, "bin", n)
                     for n in ("python3", "python%d.%d" % sys.version_info[:2])]
        for cand in cands:
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return sys.executable


class Ctx:
    def __init__(self, a):
        self.home = os.path.abspath(os.path.expanduser(a.home or "~"))
        self.platform = a.platform or ("windows" if os.name == "nt" else
                                       "darwin" if sys.platform == "darwin" else "linux")
        self.program = getattr(a, "program", None) or None
        self.python = None if self.program else a.python or system_python()
        # the app's parts are beside this file; the script's are where it put them
        self.bridge = os.path.join(os.path.dirname(os.path.abspath(__file__)), edits.BRIDGE) if self.program \
            else a.bridge or os.path.join(self.home, ".elvar", "lib", "elvar", edits.BRIDGE)
        self.again = "try again" if self.program else "run: elvar wire"
        self.connect = "connect this computer first" if self.program else "run: elvar connect"
        self.appdata = (a.appdata or os.environ.get("APPDATA")
                        or os.path.join(self.home, "AppData", "Roaming"))
        self.apps = a.apps_dir if a.apps_dir is not None else "/Applications"
        self.dry = bool(getattr(a, "dry_run", False))
        self.remove_backups = bool(getattr(a, "remove_backups", False))
        self.refresh = bool(getattr(a, "refresh", False))
        # One tool alone (`--only mimo`): a machine whose other tools are wired some other way,
        # or not yet, has this one wired and nothing else touched.
        self.only = getattr(a, "only", None) or None
        self.state_path = os.path.join(self.home, ".elvar", "wired.json")
        self.token_file = os.environ.get("ELVAR_DOOR_TOKEN_FILE", "").strip()
        lib = os.path.dirname(self.bridge)
        self.adapter = os.path.join(lib, edits.ADAPTER)
        self.plugin = os.path.join(lib, edits.PLUGIN)
        self.hook = ntpath.join(ntpath.dirname(self.bridge), edits.RUN)  # Windows alone wires it here
        self.gateway = self._gateway()

    def connected(self):
        """A door token on this machine: a governing adapter with none refuses every call."""
        path = os.path.expanduser(self.token_file) if self.token_file else self.p(
            ".elvar", "agent-token")
        return os.path.isfile(path)

    def harness(self):
        return {"python": self.python, "adapter": self.adapter, "plugin": self.plugin,
                "hook": self.hook, "token_file": self.token_file, "program": self.program,
                "shell": self.platform != "windows", "again": self.again, "gateway": self.gateway}

    def _gateway(self):
        """The desktop app's: this computer's connection to its business's gateway, or None. The script's own
        `elvar connect` writes Claude Code's settings itself."""
        if not self.program:
            return None
        try:
            with open(self.p(".elvar", "connect.json"), encoding="utf-8") as f:
                kept = json.load(f)
            origin, run, refused = kept["origin"], kept["run_ref"], kept.get("models_refused")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None
        return {"origin": origin, "run": run, "models": not refused and not self._subscription(),
                "key": self.p(".elvar", "gateway", "key"),
                "certificate": [self.p(".elvar", "machine", n) for n in ("cert.pem", "key.pem")]}

    def _subscription(self):
        """Whether Claude Code is signed in to a Claude subscription, by presence alone (as
        mantle/bootstrap/settings.py's detect_login): its model calls are then left as they are."""
        if os.path.exists(self.p(".claude", ".credentials.json")):
            return True
        try:
            with open(self.p(".claude.json"), encoding="utf-8") as f:
                if json.load(f).get("oauthAccount"):
                    return True
        except (OSError, ValueError, AttributeError):
            pass
        if self.platform != "darwin":
            return False
        try:  # the item's attributes, never its secret; the output is dropped
            return subprocess.run(["security", "find-generic-password", "-s", "Claude Code-credentials"],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=10, check=False).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def p(self, *parts):
        return os.path.join(self.home, *parts)

    def shown(self, path):
        return "~" + path[len(self.home):] if path.startswith(self.home + os.sep) else path

    def plain(self, refused):
        return str(refused).replace(self.home + os.sep, "~" + os.sep)

    def which(self, cmd):
        return shutil.which(cmd) is not None

    def app(self, name):
        return self.platform == "darwin" and bool(self.apps) and (
            os.path.isdir(os.path.join(self.apps, name + ".app"))
            or os.path.isdir(self.p("Applications", name + ".app")))

    def entry(self):
        # -I: the client's working folder (any repository it opens) is never on the bridge's path
        e = {"command": self.program, "args": ["mcp"]} if self.program else \
            {"command": self.python, "args": ["-I", self.bridge]}
        if self.token_file:  # a path, never the token
            e["env"] = {"ELVAR_DOOR_TOKEN_FILE": os.path.expanduser(self.token_file)}
        return e


class Tool:
    def __init__(self, tid, name, *, seen, fmt=None, path=None, folder=None, why=None, part_of=None):
        self.id, self.name, self.seen, self.fmt = tid, name, seen, fmt
        self.path, self.folder, self.why = path, folder, why
        self.part_of = part_of  # a tool's second config, which goes in and out with the first
        # the company's tools for Claude Code: only with a gateway, in a file Claude Code writes all the time
        self.company = part_of == "claude-code"


def tools(c: Ctx):
    w = c.platform == "windows"
    claude_seen = (c.which("claude") or os.path.isfile(c.p(".claude.json"))
                   or os.path.isdir(c.p(".claude", "projects")))
    out = [Tool("claude-code", "Claude Code", seen=claude_seen,
                fmt="claude" if w or c.program else "hook", folder=c.p(".claude"),
                path=c.p(".claude", "settings.json"))]
    if c.program:  # the company's tools; the hook alone needs no MCP server
        out.append(Tool("claude-code-tools", "Claude Code tools", seen=claude_seen, fmt="json",
                        folder=c.home, path=c.p(".claude.json"), part_of="claude-code"))
    cur = c.p(".cursor")
    out.append(Tool("cursor", "Cursor", seen=os.path.isdir(cur) or c.which("cursor")
                    or c.app("Cursor"), fmt="json", folder=cur, path=os.path.join(cur, "mcp.json")))
    codex = os.path.expanduser(os.environ.get("CODEX_HOME", "").strip() or c.p(".codex"))
    out.append(Tool("codex", "Codex CLI", seen=os.path.isdir(codex) or c.which("codex"),
                    fmt="toml", folder=codex, path=os.path.join(codex, "config.toml")))
    if not w:  # the adapter is not built for Windows yet
        out.append(Tool("codex-hooks", "Codex CLI hooks", seen=os.path.isdir(codex), fmt="codex", folder=codex,
                        path=os.path.join(codex, "hooks.json"), part_of="codex"))
    gem = c.p(".gemini")
    out.append(Tool("gemini", "Gemini CLI", seen=os.path.isdir(gem) or c.which("gemini"),
                    fmt="json", folder=gem, path=os.path.join(gem, "settings.json")))
    if c.platform == "darwin":
        cd = c.p("Library", "Application Support", "Claude")
        out.append(Tool("claude-desktop", "Claude Desktop", seen=os.path.isdir(cd)
                        or c.app("Claude"), fmt="json", folder=cd,
                        path=os.path.join(cd, "claude_desktop_config.json")))
    elif w:
        cd = os.path.join(c.appdata, "Claude")
        out.append(Tool("claude-desktop", "Claude Desktop", seen=os.path.isdir(cd), fmt="json",
                        folder=cd, path=os.path.join(cd, "claude_desktop_config.json")))
    else:
        out.append(Tool("claude-desktop", "Claude Desktop",
                        seen=os.path.isdir(c.p(".config", "Claude")),
                        why="Claude Desktop has no official Linux build to wire"))
    kimi = os.path.expanduser(os.environ.get("KIMI_CODE_HOME", "").strip() or c.p(".kimi-code"))
    out.append(Tool("kimi", "Kimi Code", seen=os.path.isdir(kimi) or c.which("kimi"),
                    fmt=None if w else "kimi", folder=kimi, path=os.path.join(kimi, "config.toml"),
                    why="the Kimi Code adapter is not built for Windows yet" if w else None))
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    mimo = os.path.join(os.path.expanduser(xdg) if xdg else c.p(".config"), "mimocode")
    mimo_cfg = next((os.path.join(mimo, n) for n in ("mimocode.jsonc", "mimocode.json")
                     if os.path.isfile(os.path.join(mimo, n))),
                    os.path.join(mimo, "mimocode.jsonc"))
    out.append(Tool("mimo", "MiMo Code", seen=os.path.isdir(mimo) or c.which("mimo"),
                    fmt=None if w else "mimo", folder=mimo, path=mimo_cfg,
                    why="the MiMo Code adapter is not built for Windows yet" if w else None))
    observed = [
        ("windsurf", "Windsurf", c.which("windsurf") or os.path.isdir(c.p(".codeium", "windsurf"))),
        ("vscode", "VS Code", c.which("code") or os.path.isdir(c.p(".vscode"))),
        ("zed", "Zed", c.which("zed") or os.path.isdir(c.p(".config", "zed"))),
        ("opencode", "opencode", c.which("opencode") or os.path.isdir(c.p(".config", "opencode"))),
        ("aider", "Aider", c.which("aider")),
        ("goose", "Goose", c.which("goose") or os.path.isdir(c.p(".config", "goose"))),
    ]
    for tid, name, seen in observed:
        out.append(Tool(tid, name, seen=bool(seen), why="Elvar does not wire it yet"))
    return out


def _backup(path):
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    base = "%s.elvar-backup-%s" % (path, stamp)
    name, n = base, 0
    while os.path.lexists(name):
        n += 1
        name = "%s.%d" % (base, n)
    with open(path, "rb") as f:
        data = f.read()
    while True:  # 0600 from its first byte, never through a link, never over a file
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
            break
        except FileExistsError:
            n += 1
            name = "%s.%d" % (base, n)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return name


def _write(path, data, existed):
    bits = (os.stat(path).st_mode & 0o777) if existed else 0o600
    tmp = "%s.elvar-tmp.%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), bits)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


def _load_state(c):
    try:
        with open(c.state_path, encoding="utf-8") as f:
            s = json.load(f)
        return s if isinstance(s, dict) and isinstance(s.get("tools"), dict) else {"tools": {}}
    except (OSError, ValueError):
        return {"tools": {}}


def _save_state(c, state):
    folder = os.path.dirname(c.state_path)
    if not os.path.isdir(folder):
        os.makedirs(folder, mode=0o700, exist_ok=True)
    data = (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if os.path.exists(c.state_path):
        os.chmod(c.state_path, 0o600)
    _write(c.state_path, data, os.path.exists(c.state_path))


# -- per tool --

def _hook_on(c, t):
    try:
        with open(t.path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        return edits.MARK in text or bool(edits.PROGRAM.search(text))
    except OSError:
        return False


def _claude_code(c, t, mode):
    on = _hook_on(c, t) if mode == "unwire" else _found(c, t)
    where = c.shown(t.path)
    if mode == "unwire":  # install.sh --uninstall takes the hook out, before this runs
        if not on:
            return "removed", "no Elvar hook in %s" % where
        return ("would remove", "the hook from %s" % where) if c.dry else \
            ("still there", "the hook is still in %s; run: elvar uninstall" % where)
    if on:
        return "cooperating", "the Elvar hook is asked before each tool call (%s)" % where
    if c.dry:
        return "would cooperate", "the hook goes into %s once this machine is connected" % where
    return "not wired", "no hook yet; run: elvar connect"


# What each row says: a tool reached through the MCP bridge is `connected`; a tool whose every
# call the decision core is asked about first is `cooperating`. Never `enforced`: these are the person's own settings, where
# another hook can change a call after Elvar was asked about it.
SAY = {
    "mcp": {"on": "connected", "on_why": "Elvar is an MCP server in %s",
            "would": "would connect", "would_why": "add Elvar as an MCP server in %s",
            "off": "not wired", "off_why": "no Elvar entry in %s",
            "gone_why": "the Elvar entry from %s"},
    "gov": {"on": "cooperating", "on_why": "Elvar's adapter is asked before each tool call (%s)",
            "would": "would cooperate", "would_why": "Elvar's adapter goes into %s",
            "off": "not wired", "off_why": "no Elvar adapter in %s",
            "gone_why": "Elvar's adapter from %s"},
}


def _mcp(c, t, mode, state):
    edit = edits.EDITS[t.fmt]
    say = SAY["gov" if t.fmt in edits.GOVERNS else "mcp"]
    entry = c.harness() if t.fmt in edits.GOVERNS else c.entry()
    where = c.shown(t.path)
    if not os.path.isdir(t.folder):
        if mode == "unwire":
            return say["off"], "no config"
        return "seen, " + say["off"], (
            "open %s once so %s exists, then %s" % (t.name, c.shown(t.folder), c.again))
    if mode == "wire" and t.fmt in edits.GOVERNS and not c.connected():
        if c.dry:
            return say["would"], (say["would_why"] % where) + " once this machine is connected"
        return say["off"], "no token on this machine yet; " + c.connect
    raw = edits.read(t.path)
    existed = raw is not None
    prev = state["tools"].get(t.id)
    cur_sha = _sha(raw) if existed else None

    if mode == "unwire" and prev and prev.get("original") and cur_sha == prev.get("sha256"):
        if prev.get("created"):
            if c.dry:
                return "would restore", "remove %s, which Elvar made" % where
            os.unlink(t.path)
            state["tools"].pop(t.id, None)
            return "restored", "%s removed (Elvar made it)" % where
        backup = prev.get("backup")
        if backup and os.path.isfile(backup):
            if c.dry:
                return "would restore", "%s from %s" % (where, c.shown(backup))
            try:
                with open(backup, "rb") as f:
                    was = f.read()
            except OSError:
                was = None  # then only the entry comes out, below
            if was is not None:
                _write(t.path, was, True)
                state["tools"].pop(t.id, None)
                return "restored", "%s from %s" % (where, c.shown(backup))

    new, had = edit(raw, entry, mode, t.path)
    if new is None:
        if mode == "unwire":
            state["tools"].pop(t.id, None)
            return say["off"], say["off_why"] % where
        return say["on"], say["on_why"] % where
    if c.dry:
        return ((say["would"], say["would_why"] % where)
                if mode == "wire" else ("would remove", say["gone_why"] % where))
    # ~/.claude.json is Claude Code's own record of its work, written all the time: a copy is soon old, and private
    backup = _backup(t.path) if existed and not t.company else None
    _write(t.path, new, existed)
    if mode == "wire":
        keep = prev and prev.get("original") and cur_sha == prev.get("sha256")
        state["tools"][t.id] = {
            "path": t.path, "sha256": _sha(new),
            "created": prev.get("created") if keep else not existed,
            "backup": prev.get("backup") if keep else backup,
            "original": True if keep else not had,
        }
        note = " (backup %s)" % c.shown(backup) if backup else ""
        return say["on"], (say["on_why"] % where) + note
    state["tools"].pop(t.id, None)
    note = " (backup %s)" % c.shown(backup) if backup else ""
    return "removed", (say["gone_why"] % where) + note


def _whose(t):
    """edits.whose, of this tool's settings: (False, False) when it has none that can be read."""
    try:
        with open(t.path or "", "rb") as f:
            return edits.whose(f.read())
    except OSError:
        return False, False


def _named_python(t):
    try:
        with open(t.path or "", "rb") as f:
            return edits.interpreter(f.read())
    except OSError:
        return ""


def _token_files(c):
    """{the token file that the script's entries name, "" for the usual one: the tools whose entries do}."""
    out = {}
    for t in tools(c):
        if _whose(t) != (True, False):
            continue
        with open(t.path, "rb") as f:
            said = edits.token_file(t.fmt, f.read())
        if said is not None:
            said = os.path.expanduser(said)
            out.setdefault("" if said == c.p(".elvar", "agent-token") else said, []).append(t.name)
    return out


def _token(c, as_json):
    """Says the one that all of them name. An update asks, since it is run from any window: 3 when no entry says."""
    found = _token_files(c)
    if len(found) > 1:
        print("  Your agent tools use Elvar with different token files, so nothing was changed:", file=sys.stderr)
        for path, names in sorted(found.items()):
            print("    %s: %s" % (", ".join(names), c.shown(path or c.p(".elvar", "agent-token"))), file=sys.stderr)
        print("  Set ELVAR_DOOR_TOKEN_FILE to the right one and run: elvar setup", file=sys.stderr)
        return 1
    for path in found:
        print(json.dumps({"token_file": path}) if as_json else path)
    return 0 if found else 3


def named():
    """(whether any tool on this computer names the script's files, whether any names the desktop app's program)."""
    found = [_whose(t) for t in tools(Ctx(_parser().parse_args(["status"])))]
    return any(script for script, _ in found), any(app for _, app in found)


def _found(c, t) -> bool:
    """Whether Elvar is in this tool's config, by the app or by the script: for a tool it governs, asked
    before every call."""
    if t.fmt == "hook":
        if not _hook_on(c, t):
            return False
        with open(t.path, "rb") as f:
            return edits.asks_first(t.fmt, f.read())
    raw = edits.read(t.path) if os.path.isdir(t.folder) else None
    entry = c.harness() if t.fmt in edits.GOVERNS else c.entry()
    return bool(raw) and edits.EDITS[t.fmt](raw, entry, "unwire", t.path)[1] \
        and (t.fmt not in edits.GOVERNS or edits.asks_first(t.fmt, raw))


CODEX_REQUIREMENTS = "/etc/codex/requirements.toml"  # a company's, over every person's own settings


def _waits(t):
    """Why Codex does not run the hook that is in this config of its, or None: it does, or it is another tool's."""
    if t.fmt != "codex":
        return None
    texts = []
    for path in (os.path.join(t.folder, "config.toml"), CODEX_REQUIREMENTS):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                texts.append(f.read())
        except OSError:
            texts.append("")
    return edits.codex_waits(edits.read(t.path), t.path, *texts)


def report(c, why):
    """Each tool found, as it stands now: `why` holds what a run could not do, by tool."""
    rows, every = [], tools(c)
    for t in every:
        if t.part_of or (c.only and t.id != c.only) or not (t.seen or (t.fmt == "hook" and _hook_on(c, t))):
            continue
        gives = None if t.why else "cooperating" if t.fmt in edits.GOVERNS or t.fmt == "hook" else "connected"
        reason = t.why or why.get(t.id)
        try:
            state = "cannot" if t.why else gives if _found(c, t) else "off"
        except edits.Refused as e:
            state, reason = "unknown", c.plain(e)
        gap = why.get(t.id + "-tools")
        for hooks in [x for x in every if x.fmt == "codex" and x.part_of == t.id]:
            try:
                gap = _waits(hooks) if _found(c, hooks) else why.get(hooks.id)
                if gap is None and _found(c, hooks):
                    state = gives = "cooperating"
            except edits.Refused as e:
                gap = c.plain(e)
        rows.append({"id": t.id, "name": t.name, "state": state, "gives": gives,
                     "why": reason if state != gives else gap})
    return rows


def run(c: Ctx, mode: str):
    """Does `mode`, prints the summary, and returns what it could not do, by tool."""
    state, why, asked = _load_state(c), {}, mode
    rows, missing = [], []
    every, own = tools(c), c.python
    for t in every:
        mode = "status" if c.refresh and _whose(t) != (True, False) else asked
        c.python = _named_python(t) or own if c.refresh else own
        if c.only not in (None, t.id, t.part_of) or (t.company and mode == "wire" and not c.gateway):
            continue
        if t.company and mode == "wire" and not c.dry and not any(_found(c, w) for w in every if w.id == t.part_of):
            continue  # the company's tools only where each call is asked first
        if t.fmt == "hook":
            shown = t.seen or _hook_on(c, t)
            if shown:
                rows.append((t.name,) + _claude_code(c, t, "status" if mode == "status" else mode))
            else:
                missing.append(t.name)
            continue
        if not t.seen:
            if (t.fmt and not t.part_of) or t.id in ("claude-desktop", "kimi", "mimo"):
                missing.append(t.name)
            continue
        if t.why:
            rows.append((t.name, "seen, not connected", t.why))
            continue
        try:
            if mode == "status":
                say, found = SAY["gov" if t.fmt in edits.GOVERNS else "mcp"], _found(c, t)
                rows.append((t.name, say["on"] if found else say["off"],
                             c.shown(t.path) if found else c.again))
            else:
                rows.append((t.name,) + _mcp(c, t, mode, state))
                if mode == "wire" and not t.company:
                    why[t.id] = rows[-1][-1]
            waits = _waits(t) if rows[-1][1] == SAY["gov"]["on"] else None
            if waits:
                rows[-1] = (t.name, "waiting for you", waits)
        except edits.Refused as e:
            why[t.id] = c.plain(e)
            rows.append((t.name, "not wired", why[t.id]))
    mode = asked
    if not c.dry and mode != "status":
        if state["tools"] or os.path.exists(c.state_path):
            _save_state(c, state)

    head = {"wire": "Agent tools on this machine", "status": "Agent tools on this machine",
            "unwire": "Taking Elvar out of the agent tools"}[mode]
    print()
    print("  " + head + (" (dry run: nothing is written)" if c.dry else ""))
    print()
    for name, st, detail in rows:
        print("    " + name.ljust(LABEL) + st + (": " + detail if detail else ""))
    if not rows:
        print("    " + "none found")
    if missing:
        print()
        print("    Not found: " + ", ".join(missing))
    if mode == "unwire":
        _backups_left(c)
    print()
    return why


def _still_names(c, t, now) -> bool:
    """Whether this config still names Elvar. ~/.claude.json also holds what was typed and done, which may."""
    if t.company:
        try:
            return _found(c, t)
        except edits.Refused:
            pass
    return edits.names_elvar(now)


def _forget_backups(c):
    """The desktop app is leaving: a backup whose very bytes are the config again is deleted. Returns the
    others, and the tools whose config still names Elvar, which would start a program that is gone."""
    kept, left = [], []
    for t in tools(c):
        if not t.path:
            continue
        try:
            with open(t.path, "rb") as f:
                now = f.read()
        except FileNotFoundError:
            now = None
        except OSError as e:
            now = None
            left.append("%s (%s)" % (t.name, e.strerror))
        if now is not None and _still_names(c, t, now):
            left.append(t.name)
        for path in sorted(glob.glob(glob.escape(t.path) + ".elvar-backup-*")):
            if os.path.isfile(path) and not os.path.islink(path):
                try:
                    with open(path, "rb") as f:
                        same = f.read() == now
                    if same:
                        os.unlink(path)
                        continue
                except OSError:
                    pass  # it is kept, and the person is told where
            kept.append(c.shown(path))
    return {"backups": kept, "left": left}


def _backups_left(c):
    """After an uninstall, the backups Elvar made beside each config: kept, and named, unless
    --remove-backups (no question is asked: the person chooses by the flag)."""
    found = []
    for t in tools(c):
        if c.only and t.id != c.only:
            continue
        if t.path:
            found += sorted(glob.glob(glob.escape(t.path) + ".elvar-backup-*"))
    if not found:
        return
    print()
    if c.remove_backups and not c.dry:
        for f in found:
            if os.path.isfile(f) and not os.path.islink(f):
                os.unlink(f)
        print("    Removed %d backup%s Elvar made." % (len(found), "" if len(found) == 1 else "s"))
        return
    verb = "Would keep" if c.dry and not c.remove_backups else (
        "Would remove" if c.dry else "Kept")
    print("    %s %d backup%s Elvar made:" % (verb, len(found), "" if len(found) == 1 else "s"))
    for f in found:
        print("      " + c.shown(f))
    if not c.remove_backups:
        print("    To delete them too, uninstall with --remove-backups (Windows: -RemoveBackups).")


def _parser():
    ap = argparse.ArgumentParser(prog="elvar_wire.py")
    ap.add_argument("mode", choices=("wire", "unwire", "status", "uses", "token"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--refresh", action="store_true", help="wire only the tools the script is in already")
    ap.add_argument("--remove-backups", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--leaving", action="store_true", help="unwire, as the desktop app is removed")
    ap.add_argument("--program", help="the desktop app's elvar-hook, by its full path")
    ap.add_argument("--home")
    ap.add_argument("--platform", choices=("darwin", "linux", "windows"))
    ap.add_argument("--python")
    ap.add_argument("--bridge")
    ap.add_argument("--appdata")
    ap.add_argument("--apps-dir")
    ap.add_argument("--only", metavar="TOOL", help="this one tool alone (its id, as `kimi`)")
    return ap


def _timer():
    """elvar_timer.py's `sync`, where that file is beside this one."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "elvar_timer.py")
    if not os.path.isfile(path):
        return
    try:
        spec = importlib.util.spec_from_file_location("elvar_timer", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.sync()
    except (Exception, SystemExit) as e:  # noqa: BLE001 - the tools are wired: a timer that failed must not undo that
        print("  Note       no update timer (%s). To update: elvar update" % type(e).__name__)


def main(argv=None) -> int:
    ap = _parser()
    a = ap.parse_args(argv)
    if a.leaving and (a.mode != "unwire" or a.only or a.dry_run):
        ap.error("--leaving goes with unwire, of every tool")
    if a.only is not None and a.only not in {t.id for t in tools(Ctx(a))}:
        ap.error("--only: no tool %r (one of: %s)"
                 % (a.only, ", ".join(t.id for t in tools(Ctx(a)))))
    if a.refresh and (a.mode != "wire" or a.program):
        ap.error("--refresh goes with wire, and not with --program")
    c = Ctx(a)
    if a.mode == "uses":
        return 0 if any(_whose(t) == (True, False) for t in tools(c) if c.only in (None, t.id)) else 1
    if a.mode == "token":
        return _token(c, a.json)
    with contextlib.redirect_stdout(sys.stderr) if a.json else contextlib.nullcontext():
        why = run(c, a.mode)
        leaving = _forget_backups(c) if a.leaving else {}
        # the script's update timer goes with its entries; the desktop app (--program) keeps itself up to date
        if not (a.dry_run or a.program) and a.mode in ("wire", "unwire"):
            _timer()
    if a.json:
        print(json.dumps(dict(leaving, tools=report(c, why))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
