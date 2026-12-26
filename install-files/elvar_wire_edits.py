"""elvar_wire_edits: what each agent tool's own config file holds, with Elvar's entry in it or without it.

elvar_wire.py finds the tools and writes the files; it loads this one from beside itself. Each edit takes the
file's bytes and gives back the new ones, or refuses: nothing here writes. Stdlib only, Python 3.9 or later.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import urllib.parse

MARK = "elvar_agent_hook.py"        # install.sh's mark for the hook's entries
BRIDGE = "elvar_mcp_bridge.py"
# The desktop app's one program (mantle/desktop), by the end of its path. Where its entries stand,
# Elvar's are found by it, as the script's are by the names above.
PROGRAM = re.compile(r"(?:^|[/\\])elvar-hook(?:\.exe)?(?=$|[\"'\s])")
# The files the script put on this computer, as an entry of its own names them.
SCRIPT = re.compile(r"\.elvar/+(?:lib/+elvar|bin)/+elvar_(?:agent_hook|harness|mcp_bridge|mimo_plugin)\.")
SERVER = "elvar"
# Claude Code's events on Windows, and the hook's name for each (claude-code/hooks.snippet.json's
# list, which a test holds this to), each with the 30 s that snippet sets.
CLAUDE_EVENTS = (("SessionStart", "session-start"), ("UserPromptSubmit", "prompt"),
                 ("PreToolUse", "pre"), ("PostToolUse", "post"),
                 ("PostToolUseFailure", "post-failure"), ("SessionEnd", "session-end"))
CLAUDE_TIMEOUT_S = 30
CLAUDE_ENV = ("ELVAR_AGENT_HOOK_SOURCE", "ELVAR_DOOR_TOKEN_FILE")
CLAUDE_CERTIFICATE = ("CLAUDE_CODE_CLIENT_CERT", "CLAUDE_CODE_CLIENT_KEY")
# what a person who pays for the models another way has set (mantle/bootstrap/settings.py's lists)
CLAUDE_OWN_MODELS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_BASE_URL",
                     "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")
CLAUDE_DOOR = "ELVAR_DOOR_URL"      # install.sh's: kept when the app takes over its entries
# The first Claude Code that blocks a call when its hook fails to run (`onFailure`). An entry with no
# shell has no `|| exit 2`, so on an older one a hook that cannot start would let calls through.
CLAUDE_MIN = (2, 1, 295)
TOML_BEGIN = "# >>> elvar: managed by `elvar wire`; `elvar uninstall` takes it out >>>"
TOML_END = "# <<< elvar <<<"
ADAPTER = "elvar_harness.py"
PLUGIN = "elvar_mimo_plugin.js"
KIMI_BEGIN = "# >>> elvar: hooks managed by `elvar wire`; `elvar uninstall` takes them out >>>"
KIMI_END = "# <<< elvar hooks <<<"
# Kimi Code's events, and the core's name for each. PreToolUse carries `|| exit 2` and a timeout
# above the core's own 20 s ceiling, because Kimi Code lets a call through on a hook that times
# out, cannot start, or exits with anything but 0 or 2 (its runHook, 2.5.3).
KIMI_EVENTS = (("SessionStart", "session-start"), ("UserPromptSubmit", "prompt"),
               ("PreToolUse", "pre"), ("PostToolUse", "post"),
               ("PostToolUseFailure", "post-failure"), ("SessionEnd", "session-end"))
KIMI_TIMEOUT_S = 60


def have_tomllib() -> bool:
    try:
        import tomllib  # noqa: F401  (Python 3.11+)
        return True
    except ImportError:
        return False


class Refused(Exception):
    pass


def read(path):
    if os.path.islink(path):
        raise Refused("%s is a symlink; Elvar writes only a file it can see" % path)
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Refused("%s could not be read (%s)" % (path, e.strerror))


def _ours(server) -> bool:
    if not isinstance(server, dict):
        return False
    if str(server.get("headersHelper", "")).replace("\\", "/").endswith("/.elvar/bin/mcp-headers"):
        return True  # Claude Code's, as the script's `elvar connect` writes it
    args = server.get("args") or []
    return any(isinstance(x, str) and x.replace("\\", "/").endswith("/" + BRIDGE) for x in args) \
        or (args == ["mcp"] and bool(PROGRAM.search(str(server.get("command", "")))))


def _guarded(program, tool, event):
    """The shell line that asks the app's program. Its app may have been thrown away, which runs none
    of our code: then nothing is asked and the call runs. A program that is there and fails refuses it."""
    p = shlex.quote(program)
    return "[ -e %s ] || exit 0; %s %s %s%s" % (p, p, tool, event, " || exit 2" if event == "pre" else "")


def _json_edit(raw, entry, mode, path):
    """(new bytes or None for unchanged, had our entry)."""
    try:
        cur = json.loads(raw.decode("utf-8")) if raw and raw.strip() else {}
    except (ValueError, UnicodeDecodeError) as e:
        raise Refused("%s is not plain JSON (%s); left as it is" % (path, e))
    if not isinstance(cur, dict):
        raise Refused("%s is not a JSON object; left as it is" % path)
    servers = cur.get("mcpServers", {})
    if not isinstance(servers, dict):
        raise Refused("%s has an `mcpServers` that is not an object" % path)
    had = SERVER in servers
    if had and not _ours(servers[SERVER]):
        raise Refused("%s already names an MCP server `elvar` that is not Elvar's bridge" % path)
    new = json.loads(json.dumps(cur, ensure_ascii=False))
    if mode == "wire":
        new.setdefault("mcpServers", {})[SERVER] = entry
    elif had:
        del new["mcpServers"][SERVER]
        if not new["mcpServers"]:
            del new["mcpServers"]
    if new == cur:
        return None, had
    return (json.dumps(new, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), had


_BLOCK = re.compile(r"\n?" + re.escape(TOML_BEGIN) + r".*?" + re.escape(TOML_END) + r"\n?", re.S)
_TOML_CONFLICT = re.compile(
    r"(?m)^\s*\[\s*mcp_servers\s*\.\s*(?:\"elvar\"|'elvar'|elvar)\s*[\].]"
    r"|^\s*mcp_servers\s*(?:\.\s*elvar\s*)?=|^\s*mcp_servers\s*\.\s*elvar\s*\.")
# Any mcp_servers key or table at all: without a TOML parser to prove the result, Elvar's block
# is added only to a config that has none, so it can never collide with one it cannot read.
_TOML_ANY_SERVERS = re.compile(r"(?m)^[ \t]*(?:\[{1,2}[ \t]*)?[\"']?mcp_servers\b")


def _toml_ok(text, path, what):
    try:
        import tomllib  # Python 3.11+; older Pythons rely on the shape checks alone
    except ImportError:
        return
    try:
        tomllib.loads(text)
    except Exception as e:  # tomllib.TOMLDecodeError
        raise Refused("%s %s (%s); left as it is" % (path, what, e))


def _q(s: str) -> str:
    # a TOML basic string: JSON's escapes are TOML's, and a non-ASCII character stays itself
    return json.dumps(s, ensure_ascii=False)


def _toml_edit(raw, entry, mode, path):
    try:
        text = raw.decode("utf-8") if raw else ""
    except UnicodeDecodeError:
        raise Refused("%s is not UTF-8 text; left as it is" % path)
    _toml_ok(text, path, "is not valid TOML")
    had = TOML_BEGIN in text
    # the block and the one newline that parted it from the text before it: wiring again
    # rebuilds the same bytes, so a second run writes nothing
    rest = _BLOCK.sub("", text) if had else text
    if had and rest.strip() == "":
        rest = ""
    if _TOML_CONFLICT.search(rest):
        raise Refused("%s already defines an `elvar` MCP server, or an inline mcp_servers "
                      "table, outside Elvar's block" % path)
    if mode == "wire" and not have_tomllib() and _TOML_ANY_SERVERS.search(rest):
        raise Refused("%s has MCP servers of its own, and this Python (before 3.11) cannot read "
                      "TOML to prove Elvar's entry would not collide; left as it is" % path)
    if mode == "wire":
        lines = [TOML_BEGIN, "[mcp_servers.%s]" % SERVER, "command = %s" % _q(entry["command"]),
                 "args = [%s]" % ", ".join(_q(a) for a in entry["args"])]
        if entry.get("env"):
            lines.append("env = { %s }" % ", ".join(
                "%s = %s" % (k, _q(v)) for k, v in sorted(entry["env"].items())))
        lines.append(TOML_END)
        block = "\n".join(lines) + "\n"
        sep = "" if not rest else ("\n" if rest.endswith("\n") else "\n\n")
        new = rest + sep + block
        _toml_ok(new, path, "would not parse with Elvar's entry")
    else:
        new = rest
    if new == text:
        return None, had
    return new.encode("utf-8"), had


_KIMI_BLOCK = re.compile(r"\n?" + re.escape(KIMI_BEGIN) + r".*?" + re.escape(KIMI_END) + r"\n?",
                         re.S)
_KIMI_APP = re.compile(r"/elvar-hook'? kimi-code ")
_KIMI_INLINE = re.compile(r"(?m)^[ \t]*[\"']?hooks[\"']?[ \t]*=")
_TABLE = re.compile(r"(?m)^(?=[ \t]*\[)")
_HOOKS_TABLE = re.compile(r"[ \t]*\[\[[ \t]*[\"']?hooks[\"']?[ \t]*\]\]")


def _kimi_names(text) -> bool:
    return ADAPTER in text or bool(_KIMI_APP.search(text))


def _kimi_command(h, event):
    if h["program"]:
        return _guarded(h["program"], "kimi-code", event)
    cmd = "%s -I %s kimi-code %s" % (shlex.quote(h["python"]), shlex.quote(h["adapter"]), event)
    cmd = "unset PYTHONEXECUTABLE __PYVENV_LAUNCHER__; " + cmd  # macOS: both get past -I
    return cmd + " || exit 2" if event == "pre" else cmd


def _kimi_edit(raw, h, mode, path):
    """Kimi Code's config.toml with Elvar's `[[hooks]]` block in or out. Kimi Code writes this
    file itself and drops its comments when it does, so Elvar's entries are found by the
    program's name too: any `[[hooks]]` table naming elvar_harness.py, or elvar-hook for Kimi
    Code, is Elvar's."""
    try:
        text = raw.decode("utf-8") if raw else ""
    except UnicodeDecodeError:
        raise Refused("%s is not UTF-8 text; left as it is" % path)
    _toml_ok(text, path, "is not valid TOML")
    had = KIMI_BEGIN in text or _kimi_names(text)
    rest = _KIMI_BLOCK.sub("", text) if KIMI_BEGIN in text else text
    if _kimi_names(rest):  # Kimi Code rewrote the file: its tables, without Elvar's markers
        rest = "".join(seg for seg in _TABLE.split(rest)
                       if not (_HOOKS_TABLE.match(seg) and _kimi_names(seg)))
    if _kimi_names(rest):
        raise Refused("%s names Elvar outside a [[hooks]] table Elvar can take out; left as it is" % path)
    if had and rest.strip() == "":
        rest = ""
    if mode == "wire":
        if _KIMI_INLINE.search(rest):
            raise Refused("%s sets `hooks` as an inline array, which Elvar's [[hooks]] tables "
                          "would collide with; left as it is" % path)
        lines = [KIMI_BEGIN]
        for kimi_event, event in KIMI_EVENTS:
            lines += ["[[hooks]]", "event = %s" % _q(kimi_event),
                      "command = %s" % _q(_kimi_command(h, event))]
            if event == "pre":
                lines.append("timeout = %d" % KIMI_TIMEOUT_S)
        lines.append(KIMI_END)
        block = "\n".join(lines) + "\n"
        sep = "" if not rest else ("\n" if rest.endswith("\n") else "\n\n")
        new = rest + sep + block
        _toml_ok(new, path, "would not parse with Elvar's hooks")
    else:
        new = rest
    if new == text:
        return None, had
    return new.encode("utf-8"), had


def _plugin_ours(entry) -> bool:
    spec = entry[0] if isinstance(entry, list) and entry else entry
    return isinstance(spec, str) and urllib.parse.unquote(spec).replace("\\", "/").endswith(
        "/" + PLUGIN)


def _mimo_edit(raw, h, mode, path):
    """MiMo Code's config with Elvar's plugin in its `plugin` list, or out of it. Only plain JSON
    is rewritten: MiMo Code also reads comments, which a rewrite would lose."""
    try:
        cur = json.loads(raw.decode("utf-8")) if raw and raw.strip() else {}
    except (ValueError, UnicodeDecodeError):
        raise Refused("%s has comments or is not JSON, and Elvar rewrites only plain JSON; left "
                      "as it is. To govern MiMo Code, add to its \"plugin\" list: %s"
                      % (path, json.dumps(_plugin_entry(h))))
    if not isinstance(cur, dict):
        raise Refused("%s is not a JSON object; left as it is" % path)
    plugins = cur.get("plugin", [])
    if not isinstance(plugins, list):
        raise Refused("%s has a `plugin` that is not a list" % path)
    had = any(_plugin_ours(e) for e in plugins)
    new = json.loads(json.dumps(cur, ensure_ascii=False))
    kept = [e for e in plugins if not _plugin_ours(e)]
    if mode == "wire":
        new["plugin"] = kept + [_plugin_entry(h)]
    elif had:
        if kept:
            new["plugin"] = kept
        else:
            del new["plugin"]
    if new == cur:
        return None, had
    return (json.dumps(new, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), had


def _plugin_entry(h):
    # MiMo Code's plugin options: the app's program, or the interpreter the plugin starts the adapter with
    return ["file://" + urllib.parse.quote(h["plugin"].replace(os.sep, "/"), safe="/:"),
            {"program": h["program"]} if h["program"] else {"python": h["python"]}]


def _claude_ours(hook) -> bool:
    return isinstance(hook, dict) and any(
        MARK in str(x) or PROGRAM.search(str(x)) for x in [hook.get("command", "")] + list(hook.get("args") or []))


def _claude_entry(h, event):
    # No shell: Claude Code starts `command` itself with `args`. -I: no module of the repository's is
    # imported. utf8: Windows' own code page would garble what the hook prints. The app's entry has a
    # shell where there is one: it does not rest on this Claude Code's version, which an app started
    # from the desktop often cannot ask, as `claude` is not on its PATH.
    if h["program"] and h["shell"]:
        entry = {"command": _guarded(h["program"], "claude-code", event)}
    elif h["program"]:
        entry = {"command": h["program"], "args": ["claude-code", event]}
    else:
        entry = {"command": h["python"], "args": ["-I", "-X", "utf8", h["hook"], event]}
    entry = dict({"type": "command"}, timeout=CLAUDE_TIMEOUT_S, **entry)
    if event == "pre":
        entry["onFailure"] = "block"
    return entry


def _refuse_old_claude(again):
    """Refused when the Claude Code on PATH says it is older than CLAUDE_MIN."""
    exe = shutil.which("claude")
    if not exe:
        return
    try:
        said = subprocess.run([exe, "--version"], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=20, check=False).stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        return
    m = re.match(r"\s*(\d+)\.(\d+)\.(\d+)", said)
    if m and tuple(map(int, m.groups())) < CLAUDE_MIN:
        raise Refused("Claude Code %s is too old for Elvar to hold its calls on Windows; update "
                      "it to %d.%d.%d or later, then %s" % ((m.group(0).strip(),) + CLAUDE_MIN + (again,)))


def _claude_groups(groups, path):
    """One event's groups without Elvar's hooks; a group left with none goes with them."""
    if not isinstance(groups, list):
        raise Refused("%s has a hook event that is not a list; left as it is" % path)
    kept = []
    for group in groups:
        inner = group.get("hooks") if isinstance(group, dict) else None
        if not isinstance(inner, list) or not any(_claude_ours(x) for x in inner):
            kept.append(group)
            continue
        others = [x for x in inner if not _claude_ours(x)]
        if others:
            kept.append(dict(group, hooks=others))
    return kept


def _claude_add(hooks, env, h):
    if not (h["program"] and h["shell"]):
        _refuse_old_claude(h["again"])
    for claude_event, event in CLAUDE_EVENTS:
        group = {"hooks": [_claude_entry(h, event)]}
        if "ToolUse" in claude_event:
            group = dict({"matcher": "*"}, **group)
        hooks.setdefault(claude_event, []).append(group)
    env["ELVAR_AGENT_HOOK_SOURCE"] = "user"
    if h["token_file"]:
        env["ELVAR_DOOR_TOKEN_FILE"] = os.path.expanduser(h["token_file"])


def _names_key(helper, g) -> bool:
    """Whether an `apiKeyHelper` prints the gateway key: the app's, or the script's own."""
    said = str(helper or "")
    return g["key"] in said or bool(re.search(r"elvar-hook(?:\.exe)?[\"']? key$", said))


def _models_out(cur, g):
    """(env, apiKeyHelper) without what sends Claude Code's model calls to the gateway."""
    env, helper = dict(cur.get("env", {})), cur.get("apiKeyHelper")
    if env.get("ANTHROPIC_BASE_URL") == g["origin"] + "/anthropic":
        del env["ANTHROPIC_BASE_URL"]
    said = env.get("ANTHROPIC_CUSTOM_HEADERS")
    if isinstance(said, str):
        lines = said.splitlines()
        kept = [x for x in lines if x.partition(":")[0].strip().lower() not in ("x-elvar-run", "x-elvar-key")]
        if kept:
            env["ANTHROPIC_CUSTOM_HEADERS"] = said if kept == lines else "\n".join(kept)
        elif lines:
            del env["ANTHROPIC_CUSTOM_HEADERS"]
    for name, path in zip(CLAUDE_CERTIFICATE, g["certificate"]):
        if env.get(name) == path:
            del env[name]
    return env, None if _names_key(helper, g) else helper


def _models_in(env, helper, g, program, shell):
    """Claude Code's model calls through the gateway, when nothing of the person's own pays for them: a key
    of theirs would otherwise be sent to it, or used in its place. One set in a shell alone is not seen: an app
    started from the desktop has no shell."""
    if not g["models"] or helper or any(env.get(k) for k in CLAUDE_OWN_MODELS):
        return helper
    env["ANTHROPIC_BASE_URL"] = g["origin"] + "/anthropic"
    env["ANTHROPIC_CUSTOM_HEADERS"] = "\n".join(
        [x for x in [env.get("ANTHROPIC_CUSTOM_HEADERS")] if x] + ["X-Elvar-Run: " + g["run"]])
    env.update(zip(CLAUDE_CERTIFICATE, g["certificate"]))
    # where there is a shell, not the app's program: an app thrown away does not stop the person's model calls
    return "cat " + shlex.quote(g["key"]) if shell else '"%s" key' % program


def _claude_edit(raw, h, mode, path):
    """Claude Code's user settings with Elvar's hook on each event, or without it. From the desktop app, on a
    computer with a gateway connection, its model calls too."""
    try:
        cur = json.loads(raw.decode("utf-8-sig")) if raw and raw.strip() else {}
    except (ValueError, UnicodeDecodeError) as e:
        raise Refused("%s is not plain JSON (%s); left as it is" % (path, e))
    if not isinstance(cur, dict) or not isinstance(cur.get("hooks", {}), dict) \
            or not isinstance(cur.get("env", {}), dict):
        raise Refused("%s is not settings Elvar can read; left as it is" % path)
    hooks = {event: _claude_groups(groups, path) for event, groups in cur.get("hooks", {}).items()}
    had = hooks != cur.get("hooks", {})
    hooks = {event: groups for event, groups in hooks.items() if groups or not had}
    ours = CLAUDE_ENV + ((CLAUDE_DOOR,) if mode == "unwire" else ())
    g, helper = h.get("gateway"), cur.get("apiKeyHelper")
    env = dict(cur.get("env", {}))
    if g:
        env, helper = _models_out(cur, g)
    env = {k: v for k, v in env.items() if not (had and k in ours)}
    had = had or env != cur.get("env", {}) or helper != cur.get("apiKeyHelper")
    if mode == "wire":
        _claude_add(hooks, env, h)
        if g:
            helper = _models_in(env, helper, g, h["program"], h["shell"])
    new = dict(cur, apiKeyHelper=helper) if helper else {k: v for k, v in cur.items() if k != "apiKeyHelper"}
    for key, value in (("hooks", hooks), ("env", env)):
        if value or (key in cur and not had):
            new[key] = value
        else:
            new.pop(key, None)
    if new == cur:
        return None, had
    return (json.dumps(new, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), had


EDITS = {"json": _json_edit, "toml": _toml_edit, "kimi": _kimi_edit, "mimo": _mimo_edit,
         "claude": _claude_edit}
GOVERNS = ("kimi", "mimo", "claude")


_KIMI_PRE = re.compile(r"(?m)^[ \t]*event[ \t]*=[ \t]*[\"']PreToolUse[\"']")
_KIMI_MATCHER = re.compile(r"(?m)^[ \t]*matcher[ \t]*=")


def _claude_asks(raw):
    try:
        cur = json.loads(raw.decode("utf-8-sig"))
        groups = [] if cur.get("disableAllHooks") else cur["hooks"]["PreToolUse"]
        return any(_claude_ours(hook) and re.search(r"\bpre\b", " ".join(
                       [str(hook.get("command", ""))] + [str(a) for a in hook.get("args") or []]))
                   for group in groups if group.get("matcher") in (None, "", "*") for hook in group["hooks"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def names_elvar(raw) -> bool:
    """Whether anything in this config still names a program of Elvar's, whatever its format."""
    text = raw.decode("utf-8", "replace")
    return any(name in text for name in (MARK, ADAPTER, BRIDGE, PLUGIN)) or bool(PROGRAM.search(text))


def whose(raw):
    """(whether anything in this config names the script's files, whether anything names the desktop app's program)."""
    text = urllib.parse.unquote(raw.decode("utf-8", "replace")).replace("\\", "/")
    return bool(SCRIPT.search(text)), bool(PROGRAM.search(text))


_TOML_TOKEN = re.compile(r'ELVAR_DOOR_TOKEN_FILE = ("(?:[^"\\\n]|\\.)*")')


def token_file(fmt, raw):
    """The token file that the script's entry in this config names, "" when it names none and so means the usual one. None
    when this kind of entry never says (Kimi Code's, MiMo Code's), or the config cannot be read and so is not written."""
    try:
        if fmt == "toml":
            block = _BLOCK.search(raw.decode("utf-8"))
            named = _TOML_TOKEN.search(block.group()) if block else None
            return (json.loads(named.group(1)) if named else "") if block else None
        cur = json.loads(raw.decode("utf-8"))
        if fmt == "json":
            cur = cur["mcpServers"][SERVER]
        elif fmt not in ("claude", "hook"):
            return None
        named = (cur.get("env") or {}).get("ELVAR_DOOR_TOKEN_FILE")
        return named.strip() if isinstance(named, str) else ""
    except (ValueError, LookupError, TypeError, AttributeError):
        return None


def asks_first(fmt, raw) -> bool:
    """Whether this config has Elvar asked before EVERY call: the one entry that holds a call. The others only
    record, and a person or a tool can take out one and leave the rest."""
    if fmt in ("claude", "hook"):
        return bool(_claude_asks(raw))
    if fmt == "kimi":
        return any(_HOOKS_TABLE.match(table) and _kimi_names(table) and _KIMI_PRE.search(table)
                   and not _KIMI_MATCHER.search(table)
                   for table in _TABLE.split(raw.decode("utf-8", "replace")))
    return True  # MiMo Code has one plugin, for every event
