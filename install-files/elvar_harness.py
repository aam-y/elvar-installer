#!/usr/bin/env python3
"""elvar_harness: Elvar's governance for an agent harness that is not Claude Code.

PRODUCT CODE, beside elvar_agent_hook.py and under the same rules: the standard library only,
parses as Python 3.9, runs with no venv, and is started `python3 -I` so no folder an agent works
in is ever on its import path.

    python3 -I elvar_harness.py <harness> <event>   < that harness's own event JSON

    harness   kimi-code | mimo-code | codex
    event     session-start | pre | post | post-failure | prompt | session-end

ONE DECISION CORE, A THIN ADAPTER PER HARNESS. Every decision is
elvar_agent_hook.py's: its door call, its policy, its stop, its late spool, its fail table. This
file only translates. It turns the harness's event into the event the core reads (Claude Code's
shape: session_id, cwd, tool_name, tool_input, tool_use_id, model), runs the core in-process with
VENDOR set to the harness, and turns the core's answer into the harness's own:

    the core says         Kimi Code (a command hook)          MiMo Code (elvar_mimo_plugin.js)
    allow (silence)       exit 0                              {"decision": "allow"}
    deny                  exit 2, the reason on stderr        {"decision": "deny", "reason": ...}
    ask (a held call      exit 2: no hook in either harness can put a call to the person at the
      only the keyboard   keyboard, so a call Claude Code would ask about is refused here, and the
      may release)        reason says so
    block (a prompt)      exit 2, the reason on stderr        {"decision": "deny", "reason": ...}
                                                              (chat.message: the plugin throws)
    the core failed       exit 2 on `pre`: a call that cannot be checked is refused, as the core
                          refuses it under Claude Code; every other event lets the session go on

FAILING THE SAME WAY. Kimi Code lets a call through on a hook that times out, cannot start, or
exits with anything but 0 or 2 (its runHook, read in the 2.5.3 binary). So `elvar wire` writes the
`pre` command with `|| exit 2` and a timeout above the core's own ceiling, and this file turns any
failure of its own on `pre` into exit 2. The MiMo plugin refuses a call whenever this file exits
non-zero, prints no answer it can read, or does not answer in time.

CODEX takes Kimi Code's answers: exit 2 and the reason on stderr. Measured on 0.180.0 on 26 Dec 2026: it runs
the call on an `ask`, on any other exit and on a hook that runs out of time, unless the entry says
`onFailure: "block"`, which `elvar wire` writes. One `apply_patch` call can change many files, and the
business's Rules read one path at a time, so each file is asked about as a write of its own and the patch
runs only if every one may. Its PostToolUse does not say whether the call failed, so the record says `ran`.

WHAT A REPOSITORY CANNOT DO. The core refuses ELVAR_GOVERNED=off when a Claude Code settings file
sets it, because Claude Code merges a repository's `env` into the hook's. No harness here has
a repository-level setting this file could scan the same way, so it never honours the variable at
all: under each of them, governance is on until a person runs `elvar unwire` (which a
governed agent's own call to it is asked about first), and a session that starts with the
variable set is told so. Codex has one this file cannot see: a trusted folder's own .codex/config.toml with
`[features] hooks = false` stops it running any hook there, over the person's own setting (measured on 0.180.0 on
26 Dec 2026). Only a company's requirements.toml is above it (codex/requirements.toml). The harness's name is this file's argument, written by `elvar wire`,
never a field of the event or the environment.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import time
import unicodedata

HARNESSES = {"kimi-code": "Kimi Code", "mimo-code": "MiMo Code", "codex": "Codex"}
CORE = "elvar_agent_hook.py"
EVENT_MAX = 8 * 1024 * 1024
HARNESS_SUFFIX = ".harness"

# Each harness's tool names, as Claude Code's, so one business's rules (written against Claude
# Code's names: the policy's classes match a tool by name and a field by name) apply to every
# harness alike. A name not here keeps the harness's own. Captured from each harness's own tool
# list (Kimi Code 2.5.3, MiMo Code 0.1.17, Codex 0.180.0), so a new tool in a later version is matched by the
# business's `unmatched` class until it is added here.
TOOLS = {
    "kimi-code": {"FetchURL": "WebFetch"},
    "mimo-code": {
        "bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "glob": "Glob",
        "grep": "Grep", "notebook_edit": "NotebookEdit", "webfetch": "WebFetch",
        "websearch": "WebSearch", "task": "Task", "skill": "Skill", "todowrite": "TodoWrite",
    },
    "codex": {"update_plan": "TodoWrite", "spawn_agent": "Task", "view_image": "Read"},
}
# A field Claude Code names otherwise, added beside the harness's own (never in its place), so a
# rule on `file_path` matches and the core's target is the path. Keyed by the Claude Code name.
FIELDS = {
    "kimi-code": {"Read": {"path": "file_path"}, "Write": {"path": "file_path"},
                  "Edit": {"path": "file_path"}},
    "mimo-code": {},
    "codex": {"Read": {"path": "file_path"}},
}
# Codex's patch headers that name a file, and the Claude Code tool each is. Codex reads a header with the
# spaces around it taken off, so a line of a file's own that looks like one is asked about too: one file
# too many, never one too few.
PATCH_FILES = (("*** Add File: ", "Write"), ("*** Update File: ", "Edit"), ("*** Delete File: ", "Edit"),
               ("*** Move to: ", "Edit"))
# What Codex takes off a header line: Rust's trim(), not Python's strip(), which also takes \x1c to \x1f.
TRIMMED = ("\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
           "\u2028\u2029\u202f\u205f\u3000")
UNREADABLE = ("Elvar: a file name in this patch holds a control or separator character, so it cannot be "
              "checked and the patch is refused")
# No file of a patch is asked about after this: with the core's own ceiling of 20 s for the last one, the
# answer still comes before the 60 s at which the harness gives up on the hook.
PATCH_ASK_S = 35
# Codex gives a SessionEnd hook 3 s at most, and ends it there.
SESSION_END_S = 2
CANNOT_ASK = ("%s cannot put a call to the person at the keyboard from a hook, so Elvar refuses "
              "a call Claude Code would ask about: ")
OFF_NOT_HONOURED = ("Elvar stays on: ELVAR_GOVERNED=off is not honoured in %s, where "
                    "no setting a repository or an agent can write may switch it off. To run "
                    "without Elvar, a person runs: elvar unwire")


def _core():
    """elvar_agent_hook.py from this file's own folder, by path: `-I` keeps every other folder,
    the agent's working one included, off the import path, and so does this."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), CORE)
    spec = importlib.util.spec_from_file_location("elvar_agent_hook", path)
    if spec is None or spec.loader is None:
        raise ImportError("%s is not beside elvar_harness.py" % CORE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tool(harness: str, name, tool_input):
    if not isinstance(name, str):
        return name, tool_input
    claude = TOOLS[harness].get(name, name)
    if not isinstance(tool_input, dict):
        return claude, tool_input
    out = dict(tool_input)
    for theirs, ours in FIELDS[harness].get(claude, {}).items():
        if theirs in out and ours not in out:
            out[ours] = out[theirs]
    return claude, out


def translate(harness: str, native: dict) -> dict:
    """The core's event, from the harness's own. Only fields the core reads are carried."""
    if harness == "kimi-code":
        # Kimi Code sends Claude Code's names, snake_cased, on every event (captured from 2.5.3):
        # session_id, cwd, tool_name, tool_input, tool_call_id; the model on SessionStart alone.
        tool, tool_input = _tool(harness, native.get("tool_name"), native.get("tool_input"))
        out = {"session_id": native.get("session_id"), "cwd": native.get("cwd"),
               "tool_name": tool, "tool_input": tool_input,
               "tool_use_id": native.get("tool_call_id"), "model": native.get("model")}
    elif harness == "mimo-code":
        # What elvar_mimo_plugin.js hands on: the plugin hook's own `input` and `args`, the
        # session's folder, and the model chat.params last named for the session.
        inp = native.get("input") if isinstance(native.get("input"), dict) else {}
        tool, tool_input = _tool(harness, inp.get("tool"), native.get("args"))
        out = {"session_id": inp.get("sessionID"), "cwd": native.get("directory"),
               "tool_name": tool, "tool_input": tool_input, "tool_use_id": inp.get("callID"),
               "model": native.get("model")}
    elif harness == "codex":
        # Codex sends Claude Code's own names, and the model on every event but the last. A tool's input
        # can be a plain string.
        tool, tool_input = _tool(harness, native.get("tool_name"), native.get("tool_input"))
        if tool_input is not None and not isinstance(tool_input, dict):
            tool_input = {"input": tool_input}
        if tool == "Read" and isinstance(tool_input.get("file_path"), str):
            tool_input["file_path"] = _whole(native.get("cwd"), tool_input["file_path"])
        out = {"session_id": native.get("session_id"), "cwd": native.get("cwd"), "tool_name": tool,
               "tool_input": tool_input, "tool_use_id": native.get("tool_use_id"),
               "model": native.get("model"), "reason": native.get("reason")}
    else:
        raise ValueError("unknown harness")
    return {k: v for k, v in out.items() if v is not None}


def _whole(cwd, path: str) -> str:
    """The path with the folder it is read from: `main.tf`, written in `infra/`, is a write in `infra/`."""
    return os.path.join(cwd, path) if isinstance(cwd, str) and cwd else path


class Unreadable(ValueError):
    """A patch names a file that cannot be passed on as Codex will read it."""


def _named(patch: str):
    """(tool, name) for each header of a patch, the lines cut as Codex cuts them: at "\\n" alone. Python's
    splitlines() also cuts at U+2028 and others, which would ask about half of a name and let the whole of it be
    written. What stands before a name is part of it."""
    for line in patch.split("\n"):
        line = line.strip(TRIMMED)
        for header, tool in PATCH_FILES:
            if line.startswith(header):
                name = line[len(header):]
                if any(c != " " and (unicodedata.category(c) == "Cc" or unicodedata.category(c)[0] == "Z")
                       for c in name):
                    raise Unreadable(UNREADABLE)
                yield tool, name


def calls(harness: str, payload: dict) -> list:
    """The calls to ask about: the one the harness is making or, for a patch, a write of each file in it.
    Each carries the whole patch, so an approval of one file is for this patch and no other. A patch that
    names no file Elvar can read is a write with no path, which the Rules hold where an area is set."""
    if harness != "codex" or payload.get("tool_name") != "apply_patch":
        return [payload]
    patch = payload.get("tool_input", {}).get("command")
    files = []
    for tool, name in _named(patch) if isinstance(patch, str) else ():
        found = (tool, _whole(payload.get("cwd"), name))
        if found not in files:
            files.append(found)
    if not files:
        return [dict(payload, tool_name="Edit")]
    out = [dict(payload, tool_name=tool, tool_input={"file_path": path, "patch": patch})
           for tool, path in files]
    call_id = payload.get("tool_use_id")
    if len(out) > 1 and isinstance(call_id, str):
        for n, call in enumerate(out, 1):
            call["tool_use_id"] = "%s#%d" % (call_id[:120], n)
    return out


def _reason(reasons: list, asked: int):
    """What the agent reads: the one reason there is, or for a patch each reason with its files."""
    by_why = {}
    for path, why in reasons:
        by_why.setdefault(why, []).append(path)
    if len(by_why) < 2 and len(reasons) in (0, asked):
        return next(iter(by_why), None)
    lines = ["%s: %s" % (", ".join(paths), why) if None not in paths else why for why, paths in by_why.items()]
    return ("Elvar: this patch changes %d files and none of it was applied. Make the same patch again only "
            "once every file named here may be changed.\n%s" % (asked, "\n".join(lines)))


def ask(core, harness: str, event: str, asked: list):
    """(blocked, reason, notice) for all of `asked`. Every one is put to the core even after a refusal: the
    files of a patch that need an approval are then all waiting for it at once."""
    started, reasons, notices = time.monotonic(), [], []
    for n, call in enumerate(asked):
        if n and time.monotonic() - started > PATCH_ASK_S:
            left = len(asked) - n
            cfg = core._config()
            if event != "pre" or (cfg is not None and core._watching(cfg)):
                core._add_dropped(core._state_dir(), left)  # it runs; the record says how many it lacks
            else:
                reasons.append((None, "Elvar: there was no time to check %d of its %d files, so it is "
                                      "refused; make a smaller patch" % (left, len(asked))))
            break
        core.CUT_DROPS[0] = len(asked) - n - 1  # what a watching business's cutoff would leave unrecorded
        code, objs = run_core(core, harness, event, call)
        blocked, reason, notice = answer(harness, code, objs)
        if blocked:
            reasons.append((call.get("tool_input", {}).get("file_path"), reason))
        if notice and notice not in notices:
            notices.append(notice)
    if event == "pre" and reasons:
        # Refused here, an `ask` and a failed core too, so none of it runs: its post-failure (Kimi Code
        # fires one) must not close its hold. The core marks only its own denies.
        for call in asked:
            core._remember_refused(call)
    return bool(reasons), _reason(reasons, len(asked)), "\n".join(notices)


def _remember_model(core, payload: dict) -> None:
    """Kimi Code names the model only at SessionStart; a session the door first hears of on a
    later call is still opened with it. Kept beside the core's own session files, 0600."""
    try:
        key = core._session_key(payload)
        path = os.path.join(core._state_dir(), "sessions", key + HARNESS_SUFFIX)
        model = payload.get("model")
        if isinstance(model, str) and model:
            core._write_private(path, json.dumps({"model": model[:120]}))
            return
        kept = core._read_json(path)
        if isinstance(kept, dict) and isinstance(kept.get("model"), str):
            payload["model"] = kept["model"]
    except Exception:  # noqa: BLE001 - the model is a label; the core decides without it
        pass


def run_core(core, harness: str, event: str, payload: dict):
    """(exit code, the JSON objects the core printed), with the core's stdin and stdout this
    file's buffers and its vendor the harness."""
    core.VENDOR[0] = harness
    data = json.dumps(payload).encode("utf-8")
    old_in, old_out = sys.stdin, sys.stdout
    sys.stdin = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8")
    out = io.StringIO()
    sys.stdout = out
    try:
        code = core.main(["elvar_agent_hook.py", event])
    finally:
        sys.stdin, sys.stdout = old_in, old_out
    objs = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    return code, objs


def answer(harness: str, code: int, objs: list):
    """(blocked, reason, notice) from what the core said."""
    reason, notices = None, []
    for obj in objs:
        if not isinstance(obj, dict):
            raise ValueError("the core printed something that is not a JSON object")
        said = obj.get("systemMessage")
        if isinstance(said, str) and said:
            notices.append(said)
        hso = obj.get("hookSpecificOutput")
        if isinstance(hso, dict) and hso.get("permissionDecision") in ("deny", "ask"):
            why = hso.get("permissionDecisionReason")
            why = why if isinstance(why, str) and why else "Elvar: refused"
            if hso["permissionDecision"] == "ask":
                body = why[len("Elvar: "):] if why.startswith("Elvar: ") else why
                why = "Elvar: " + (CANNOT_ASK % HARNESSES[harness]) + body
            reason = why
        elif obj.get("decision") == "block":
            why = obj.get("reason")
            reason = why if isinstance(why, str) and why else "Elvar: blocked"
    if reason is None and code != 0:
        reason = "Elvar: the hook failed; a call it cannot check is refused"
    return reason is not None, reason, "\n".join(notices)


def _say(harness: str, event: str, blocked: bool, reason, notice: str) -> int:
    if harness in ("kimi-code", "codex"):
        if blocked:
            sys.stderr.write((reason or "Elvar: refused") + ("\n" + notice if notice else "")
                             + "\n")
            return 2
        if notice:
            sys.stdout.write(json.dumps({"systemMessage" if harness == "codex" else "message": notice}) + "\n")
        return 0
    out = {"decision": "deny" if blocked else "allow"}
    if blocked:
        out["reason"] = reason
    if notice:
        out["message"] = notice
    sys.stdout.write(json.dumps(out) + "\n")
    return 0


def main(argv: list) -> int:
    harness = argv[1] if len(argv) > 1 else ""
    event = argv[2] if len(argv) > 2 else ""
    try:
        core = _core()
        if harness not in HARNESSES or event not in core.EVENTS:
            sys.stderr.write("Elvar harness adapter: expected <%s> <%s>\n"
                             % ("|".join(HARNESSES), "|".join(core.EVENTS)))
            return 2
        raw = sys.stdin.buffer.read(EVENT_MAX + 1)
        if len(raw) > EVENT_MAX:
            raise ValueError("the event is larger than %d bytes" % EVENT_MAX)
        native = json.loads(raw.decode("utf-8"))
        if not isinstance(native, dict):
            raise ValueError("the event is not a JSON object")
        payload = translate(harness, native)
        notices = []
        if core._is_off(os.environ.pop("ELVAR_GOVERNED", None)) and event == "session-start":
            notices.append(OFF_NOT_HONOURED % HARNESSES[harness])
        _remember_model(core, payload)
        if harness == "codex":
            core.RAN[0] = "ran"
            if event == "session-end":
                core.TIMEOUT_RANGE_S = (core.TIMEOUT_RANGE_S[0], SESSION_END_S)
        blocked, reason, notice = ask(core, harness, event, calls(harness, payload))
        notice = "\n".join(notices + ([notice] if notice else []))
        if event != "pre" and event != "prompt":
            blocked = False  # nothing else blocks under Claude Code either
        return _say(harness, event, blocked, reason, notice)
    except BaseException as exc:  # noqa: BLE001 - a call that cannot be checked is refused
        try:
            sys.stderr.write(UNREADABLE + "\n" if isinstance(exc, Unreadable) else
                             "Elvar: the adapter failed (%s); %s\n"
                             % (type(exc).__name__, "this call is refused" if event == "pre"
                                else "the session goes on"))
        except BaseException:  # noqa: BLE001
            pass
        return 2 if event == "pre" else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
