#!/usr/bin/env python3
"""ci_install_smoke: run the hosted installer on this OS against fakes, and prove what it left.

    python3 mantle/hook/ci_install_smoke.py [folder]

The folder holds the installer as customers are served it: `install`, `install.ps1` and
`install-files/`. Without one it is apps/console/public/, which build_installer.py writes. It runs on macOS, Windows and
Linux; macOS and Linux take the same `install`. It serves the folder and a fake door on loopback, so
nothing signs in, holds a secret or writes to a live console. The installer is run by its one-line
form (`curl ... | sh`; `irm` under Windows PowerShell 5.1), then:

  - the installed files are the ones the installer pins, byte for byte, and the CLI starts;
  - the token and the door are where the installer says, and the token is in none of its output;
  - the installer made one call sent the hook's way, a read that records nothing;
  - the Claude Code hook, run as settings.json names it, asks the door about one tool call and
    obeys the answer. A call the door holds is refused until it is approved, then runs once; one no
    admin can approve is asked at the keyboard. On Windows, a token file any repository could have brought is refused, and
    uninstalling leaves no hook in settings.json;
  - on Windows, `elvar wire` where no Python is found installs one for this user and wires with it;
  - the MCP server wired into Cursor, run as mcp.json names it, carries one call to the door and
    back;
  - `elvar setup --refresh` changes no setting that is as it should be, and wires no other tool;
  - `elvar update` refuses a version that the wrong key signed, then puts the next one in place of
    this one, and the hook and the MCP server work from it. The keys are made here, for this run:
    update_trust.json, as installed, is given this run's root key and this origin's address.

Nothing here skips: anything that cannot be proved fails. macOS and Linux install into a HOME of
their own. Windows PowerShell takes HOME from the user's profile, so Windows installs into the
real one and is refused outside GitHub Actions.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PUBLIC = (Path(sys.argv[1]).resolve() if len(sys.argv) > 1
          else Path(__file__).resolve().parents[2] / "apps" / "console" / "public")
FILES = PUBLIC / "install-files"
WINDOWS = os.name == "nt"
ORG_ID = "aaaaaaaa-0000-4000-8000-000000000000"
TOKEN = "elvar_mcp_" + "Ci0" * 14
MARKER = "ci-smoke-marker"
HOLD_ID = "1f2e3d4c-5b6a-4789-8abc-def012345678"
HELD = "echo held-for-an-admin"  # the call the stand-in door holds until it is approved
ASKED = "echo held-for-the-keyboard"  # the call it holds and no admin can approve
TIMEOUT_S = 240  # _why: one installer command; it takes seconds, or a minute or two when it installs Python


class Handler(BaseHTTPRequestHandler):
    """The origin (GET, the folder) and the door (POST, /mcp) in one."""

    def log_message(self, *a):
        pass

    def _send(self, status: int, body: bytes, ctype: str):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.fetched.add(self.path)
        if self.path in self.server.release:
            return self._send(200, self.server.release[self.path], "application/octet-stream")
        f = PUBLIC / self.path.lstrip("/")
        if ".." in self.path or not f.is_file():
            return self._send(404, b"", "text/plain")
        self._send(200, f.read_bytes(), "text/plain; charset=utf-8")

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        status, answer = self.server.answer(self.path, self.headers.get("Authorization"), req)
        self._send(status, json.dumps(answer).encode(), "application/json")


class Fake(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server_address[1]
        self.polls = 0
        self.fetched: set[str] = set()  # every path asked of the origin
        self.release: dict[str, bytes] = {}  # what an update asks for, by path
        self.calls: list[tuple[str, dict]] = []  # (verb, arguments) of each authorised call
        self.checks = 0  # how often the hook's own `check` was heard
        self.approved = False  # whether an admin has approved the held call
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def answer(self, path, auth, req):
        if path == "/mcp/connect/start":
            return 200, {"device_code": "elvar_dc_" + "d" * 43, "user_code": "BCDF-GHJK",
                         "verification_uri": "https://console.example.test/connect",
                         "expires_in": 120, "interval": 1}
        if path == "/mcp/connect/poll":
            self.polls += 1
            if self.polls == 1:  # as the real door does until a person has approved
                return 400, {"error": "authorization_pending", "status": "authorization_pending"}
            return 200, {"access_token": TOKEN, "token_type": "Bearer", "status": "approved",
                         "org_slug": "ci-smoke", "org_id": ORG_ID}
        if path != "/mcp" or auth != "Bearer " + TOKEN:
            return 401, {"error": "invalid_token"}
        if req["method"] == "tools/list":
            self.checks += 1
            return 200, {"jsonrpc": "2.0", "id": req["id"], "result": {"tools": [{"name": "agent_act"}]}}
        verb, args = req["params"]["name"], req["params"]["arguments"]
        self.calls.append((verb, args))
        if verb == "agent_session_open":
            expires = datetime.now(timezone.utc) + timedelta(hours=1)
            value = {"session_id": str(uuid.uuid4()), "policy": {
                "version": "ci", "expires_at": expires.isoformat(), "unmatched": "gated",
                "classes": [{"id": "gated", "gated": True, "match": [{"tool": "Bash"}]}]}}
        elif verb == "agent_act":
            value = self.verdict(json.dumps(args))
        else:
            value = {"echo": MARKER}
        return 200, {"jsonrpc": "2.0", "id": req["id"], "result": {"structuredContent": value}}

    def verdict(self, act: str) -> dict:
        approvable = HELD in act
        if not approvable and ASKED not in act:
            return {"verdict": "deny", "decision": "deny", "reason": MARKER}
        if approvable and self.approved:
            self.approved = False  # an approval lets the call run once
            return {"verdict": "allow", "decision": "allow"}
        return {"verdict": "hold", "decision": "deny", "reason": MARKER,
                "hold": {"id": HOLD_ID, "state": "pending", "approvable": approvable,
                         "why_not": None if approvable else "admin"}}


def check(ok, what: str, detail: str = ""):
    if not ok:
        raise SystemExit("FAIL: %s\n%s" % (what, detail))
    print("ok: " + what, flush=True)


def run(argv, env, what: str, stdin: str = "", code: int = 0) -> str:
    p = subprocess.run(argv, env=env, input=stdin, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=TIMEOUT_S)
    out = p.stdout + p.stderr
    check(p.returncode == code, what + " (exit %d)" % p.returncode, out)
    check(TOKEN not in out, what + ": the token is not in its output")
    return out if code else p.stdout


def pinned(script: str) -> list[tuple[str, str]]:
    block = (PUBLIC / script).read_text(encoding="utf-8").split("elvar-manifest: begin", 1)[1]
    pins = re.findall(r"(?m)^([0-9a-f]{64})  (\S+)$", block.split("elvar-manifest: end", 1)[0])
    check(pins, "%s pins the files it fetches" % script)
    return pins


def check_parts(lib: Path, script: str):
    for digest, rel in pinned(script):
        f = lib / rel
        check(f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest() == digest,
              "installed %s is the pinned file" % rel)


def check_fetched(door: Fake, script: str):
    """Both installers default to the live console: prove the files came from here."""
    missing = [rel for _, rel in pinned(script) if "/install-files/" + rel not in door.fetched]
    check(not missing, "every file %s pins was fetched from the fake origin" % script,
          ", ".join(missing))


def check_version(said: str):
    """elvar_update.py, which `elvar update` runs too, starts here and reads what the installer put beside it."""
    version = re.search(r"(?m)^VERSION=(\S+)$", (FILES / "elvar").read_text(encoding="utf-8")).group(1)
    check("Version    " + version in said, "elvar status says the version", said)


def check_connected(home: Path, door: Fake):
    token = home / ".elvar" / "agent-token"
    check(token.is_file() and token.read_text(encoding="utf-8").strip() == TOKEN,
          "the token is saved", str(token))
    business = home / ".elvar" / "agent-token.business"
    check(business.is_file() and business.read_text(encoding="utf-8").strip() == ORG_ID,
          "the business is kept beside it", str(business))
    conf = home / ".elvar" / "hook.conf"
    check(conf.is_file() and json.loads(conf.read_text(encoding="utf-8"))["door_url"]
          == door.url + "/mcp", "hook.conf names the door")
    check(door.checks == 1 and not door.calls,
          "the install made one call sent the hook's way, and recorded no act")


def check_bridge(home: Path, env: dict, door: Fake):
    mcp = home / ".cursor" / "mcp.json"
    check(mcp.is_file(), "Cursor's mcp.json is there")
    server = json.loads(mcp.read_text(encoding="utf-8")).get("mcpServers", {}).get("elvar")
    check(server, "Cursor is wired with the elvar server")
    call = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "ci_smoke", "arguments": {}}}
    out = run([server["command"], *server["args"]], env, "the installed MCP server answers",
              json.dumps(call) + "\n")
    answer = json.loads(out.splitlines()[0])
    check(answer.get("id") == 7 and MARKER in out and ("ci_smoke", {}) in door.calls,
          "one call went through the MCP server to the door and back", out)


def cli(home: Path, *args: str) -> list[str]:
    """The installed command line; an option is spelt as each system's own script has it."""
    bin_ = home / ".elvar" / "bin"
    if not WINDOWS:
        return [str(bin_ / "elvar"), *args]
    return ["cmd", "/c", str(bin_ / "elvar.cmd"), *("-" + a[2:].capitalize() if a.startswith("--") else a for a in args)]


def wired(home: Path) -> dict[str, bytes]:
    return {f: (home / f).read_bytes() for f in (".claude/settings.json", ".cursor/mcp.json")}


def check_refresh(home: Path, env: dict, door: Fake):
    """What an update runs at its end, by itself."""
    before, heard = wired(home), door.checks
    another = home / ".gemini"  # a tool that came after Elvar did
    another.mkdir()
    print(run(cli(home, "setup", "--refresh"), env, "elvar setup --refresh"))
    check(wired(home) == before, "a refresh leaves settings that are as they should be")
    check(not list(another.iterdir()), "a refresh wires no tool that Elvar was not in")
    check(door.checks > heard, "a refresh asks whether Elvar hears this computer")
    another.rmdir()


class Key:
    """A key of the updater's own curve, for this run alone. Its arithmetic is the updater's."""

    def __init__(self, curve):
        self.curve, self.secret = curve, secrets.randbelow(curve.N - 1) + 1
        x, y = curve._times(self.secret, curve.G)
        self.public = self._text(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big"))

    @staticmethod
    def _text(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    def seal(self, said: dict) -> dict:
        signed, n, once = json.dumps(said), self.curve.N, secrets.randbelow(self.curve.N - 1) + 1
        r = self.curve._times(once, self.curve.G)[0] % n
        digest = int.from_bytes(hashlib.sha256(signed.encode("utf-8")).digest(), "big")
        s = pow(once, -1, n) * (digest + r * self.secret) % n
        return {"signed": signed, "signatures": [self._text(r.to_bytes(32, "big") + s.to_bytes(32, "big"))]}


def next_version() -> tuple[str, dict[str, bytes]]:
    """The version after this one, and its files: these, with its number in both command lines and a mark in the hook."""
    names = {rel for script in ("install", "install.ps1") for _, rel in pinned(script)} - {"update_trust.json"}
    files = {name: (FILES / name).read_bytes() for name in sorted(names)}
    now = re.search(rb"(?m)^VERSION=(\d+)\.(\d+)\.(\d+)$", files["elvar"])
    old, new = b".".join(now.groups()), b"%d.%d.0" % (int(now[1]), int(now[2]) + 1)
    for name, line in (("elvar", b"VERSION=%s"), ("elvar.ps1", b"$Version = '%s'")):
        check(files[name].count(line % old) == 1, f"{name} says its version once")
        files[name] = files[name].replace(line % old, line % new)
    files["elvar_agent_hook.py"] += b"# the next version\n"
    return new.decode("ascii"), files


def check_timer(home: Path, env: dict):
    """The update timer in this system's own scheduler: taken, there, and gone again. On a CI machine alone, which is
    thrown away: the scheduler is the account's, not this test HOME's, so elsewhere it is left alone."""
    if not (env.get("GITHUB_ACTIONS") and (WINDOWS or sys.platform == "darwin")):
        return
    said = run([sys.executable, "-I", "-c", TIMER, str(home / ".elvar" / "lib" / "elvar" / "elvar_timer.py")], env,
               "the system takes the update timer, and lets it go")
    check("there" in said, "the scheduler had it", said)


TIMER = """
import getpass, importlib.util, os, subprocess, sys, time
spec = importlib.util.spec_from_file_location("elvar_timer", sys.argv[1])
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)
how = u._schtasks if u.WINDOWS else u._launchd
ask = ["schtasks", "/Query", "/TN", "%s (%s)" % (u.TASK, getpass.getuser())] if u.WINDOWS else \
    ["launchctl", "print", "gui/%d/%s" % (os.getuid(), u.AGENT)]
run = [u._program(), "-I", sys.argv[1].replace("elvar_timer.py", "elvar_update.py"), "auto"]
try:
    assert how(True, run), "not taken"
    assert subprocess.run(ask, capture_output=True).returncode == 0, "not there"
    if u.WINDOWS:  # an update replaces the task from inside its own run
        name = ask[-1]
        busy = [u._program(), "-c", "import time; time.sleep(60)"]
        assert how(True, busy), "not taken"
        assert subprocess.run(["schtasks", "/Run", "/TN", name], capture_output=True).returncode == 0, "did not start"
        time.sleep(5)
        assert how(True, busy), "not replaced while it runs"
        subprocess.run(["schtasks", "/End", "/TN", name], capture_output=True)
    print("there")
finally:
    assert how(False, run)
assert subprocess.run(ask, capture_output=True).returncode != 0, "still there"
"""


def check_update(home: Path, env: dict, door: Fake):
    spec = importlib.util.spec_from_file_location("elvar_update", FILES / "elvar_update.py")
    curve = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True  # the folder is what customers are served
    spec.loader.exec_module(curve)
    root, everyday, stranger = Key(curve), Key(curve), Key(curve)
    lib = home / ".elvar" / "lib" / "elvar"
    address = door.url + "/updates/updates.json"
    trust = json.dumps({"lists": [address], "root": root.public, "epoch": 1}).encode("ascii")
    (lib / "update_trust.json").write_bytes(trust)
    version, files = next_version()
    ends = int(time.time()) + 24 * 60 * 60
    keys = root.seal({"ctx": "elvar-keys/1", "epoch": 1, "expires": ends, "keys": [everyday.public], "needs": 1,
                      "lists": [address], "minimum": {"hook": "0.0.1"}, "withdrawn_hook": []})
    listed = {"ctx": "elvar-hook/1", "version": version, "expires": ends, "commit": "0" * 40, "files": {
        name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in files.items()}}

    def offer(signer: Key):
        door.release = {f"/updates/hook/{version}/{name}": data for name, data in files.items()}
        door.release["/updates/hook.json"] = json.dumps({"keys": keys, "list": signer.seal(listed)}).encode("ascii")

    def here() -> dict[str, bytes]:
        kept = [f for folder in ("lib", "bin") for f in (home / ".elvar" / folder).rglob("*")]
        return {f.relative_to(home).as_posix(): f.read_bytes() for f in kept if f.is_file() and f.suffix != ".pyc"}

    before, settings = here(), wired(home)
    offer(stranger)
    said = run(cli(home, "update"), env, "elvar update refuses a version that the wrong key signed", code=1)
    check("not one that Elvar signed" in said and here() == before, "it says why, and changes nothing", said)
    offer(everyday)
    said = run(cli(home, "update", "--check"), env, "elvar update --check")
    check(version + " is available" in said and here() == before, "it names the next version, and changes nothing", said)
    said = run(cli(home, "update"), env, "elvar update")
    print(said)
    check("up to date: " + version in said, "it says which version is here now", said)
    after = here()
    wrong = [name for name, data in files.items() if after.get(".elvar/lib/elvar/" + name) != data]
    check(not wrong, "every file is the next version's", ", ".join(wrong))
    name = "elvar.ps1" if WINDOWS else "elvar"
    check(after[".elvar/bin/" + name] == files[name], "so is the command line")
    hook = ".elvar/bin/elvar_agent_hook.py"
    check(hook not in before or after.get(hook) == files["elvar_agent_hook.py"], "so is the hook")
    check(after[".elvar/lib/elvar/update_trust.json"] == trust, "whom this computer trusts is as it was")
    check(not [f for f in after if f.startswith((".elvar/lib/elvar.next", ".elvar/lib/elvar.old"))],
          "nothing of the exchange is left")
    check(wired(home) == settings, "the agent tools' settings are as they were")
    check(version in run(cli(home, "version"), env, "the next version's command line starts"), "it says its version")
    check("newest version" in run(cli(home, "update"), env, "elvar update, again"), "there is nothing newer")
    check_timer(home, env)
    door.calls.clear()
    check_hook(home, env, door)
    check_bridge(home, env, door)


def posix(door: Fake, home: Path, env: dict):
    env["HOME"] = str(home)
    env["ELVAR_INSTALL_ORIGIN"] = door.url
    out = run(["bash", "-c", 'set -o pipefail; curl -fsSL "$1/install" | sh -s -- '
               '--url "$1/mcp" --name ci-smoke --no-browser', "bash", door.url],
              env, "curl .../install | sh")
    print(out)
    check_fetched(door, "install")
    elvar = home / ".elvar"
    for d in (elvar, elvar / "bin", elvar / "lib", elvar / "lib" / "elvar"):
        check(d.is_dir() and stat.S_IMODE(d.stat().st_mode) == 0o700, "%s is 0700" % d.name)
    check_parts(elvar / "lib" / "elvar", "install")
    cli = elvar / "bin" / "elvar"
    check(cli.is_file() and stat.S_IMODE(cli.stat().st_mode) == 0o700, "the CLI is 0700")
    run([str(cli), "version"], env, "the installed CLI starts")
    check_version(run([str(cli), "status"], env, "elvar status"))
    check_connected(home, door)
    check(stat.S_IMODE((elvar / "agent-token").stat().st_mode) == 0o600, "the token is 0600")
    hook = elvar / "bin" / "elvar_agent_hook.py"
    check(hook.is_file() and hook.read_bytes() == (FILES / hook.name).read_bytes(),
          "the hook is installed")
    check_hook(home, env, door)


def check_hook(home: Path, env: dict, door: Fake):
    settings = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))
    snippet = json.loads((FILES / "claude-code" / "hooks.snippet.json").read_text(encoding="utf-8"))
    check(set(snippet["hooks"]) <= set(settings.get("hooks", {})), "settings.json has every event")
    entry = settings["hooks"]["PreToolUse"][0]["hooks"][0]
    argv = [entry["command"], *entry["args"]] if "args" in entry else ["sh", "-c", entry["command"]]
    event = json.dumps({"session_id": "ci-smoke", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                        "tool_input": {"command": "echo smoke"}, "tool_use_id": "t1", "cwd": str(home)})
    env = {**env, **settings["env"]}
    out = run(argv, env, "the installed hook starts", event)
    said = json.loads(out)["hookSpecificOutput"]
    check(said["permissionDecision"] == "deny" and MARKER in said["permissionDecisionReason"]
          and any(v == "agent_act" and a.get("tool") == "Bash" for v, a in door.calls),
          "the hook asked the door about the call and obeyed its answer", out)
    check_held(argv, env, event, door)
    if WINDOWS:
        check_entry_environment(home, argv, env, event)
        # this user's own file, as a clone's are, with its folder's permissions, as a clone's have
        planted = home / "planted-token"
        planted.write_text(TOKEN, encoding="utf-8")
        # the runner is an administrator, whose new files belong to the Administrators group
        run(["icacls", str(planted), "/setowner", env["USERNAME"]], env, "the planted file is this user's")
        asked = len(door.calls)
        p = subprocess.run(argv, env={**env, "ELVAR_DOOR_TOKEN_FILE": str(planted)}, input=event,
                           capture_output=True, text=True, encoding="utf-8", timeout=TIMEOUT_S)
        planted.unlink()
        check("takes its permissions from its folder" in p.stdout + p.stderr
              and ('"deny"' in p.stdout or p.returncode == 2) and len(door.calls) == asked,
              "a planted token file is refused, and so is the call", p.stdout + p.stderr)
        # another token, by the network's name for this computer's own drive: the hook does not open a share, so it goes
        # on with this computer's own token. The door knows no other, so its marker says which was sent.
        other = home / "other-token"
        other.write_text("elvar_at_" + "x" * 43, encoding="utf-8")
        shared = "\\\\127.0.0.1\\%s$%s" % (other.drive[0], str(other)[2:])
        p = subprocess.run(argv, env={**env, "ELVAR_DOOR_TOKEN_FILE": shared}, input=event,
                           capture_output=True, text=True, encoding="utf-8", timeout=TIMEOUT_S)
        other.unlink()
        check(MARKER in p.stdout and len(door.calls) > asked,
              "a token file on the network is not read: this computer's own token is sent", p.stdout + p.stderr)


def check_entry_environment(home: Path, argv: list, env: dict, event: str):
    """The wired entry starts Python with these two unset, whatever the session it starts from holds."""
    names = ["__PYVENV_LAUNCHER__", "PYTHONEXECUTABLE"]
    held = {**env, **dict.fromkeys(names, sys.executable)}
    python = argv.index("-I") - 1  # what stands before the interpreter is how the entry starts it
    show = home / "show env.py"
    show.write_text("import os, sys; print([os.getenv(n) for n in sys.argv[1:]])", encoding="utf-8")
    seen = run([*argv[:python + 1], "-I", str(show), *names], held, "the entry's start runs a script")
    show.unlink()
    check(seen.strip() == "[None, None]", "the wired hook entry starts Python with both unset", seen)
    run(argv, held, "the wired hook entry answers with both set in the session", event)


def check_held(argv: list, env: dict, event: str, door: Fake):
    """A held call: refused while an admin has it, run once when approved, then held again; one no
    admin can approve is put to the person at the keyboard."""
    def ask(command: str, what: str) -> str:
        sent = json.loads(event)
        sent.update(tool_input={"command": command}, tool_use_id=uuid.uuid4().hex)
        return run(argv, env, what, json.dumps(sent))

    def decided(out: str) -> tuple:
        said = json.loads(out)["hookSpecificOutput"] if out.strip() else {}
        return said.get("permissionDecision"), said.get("permissionDecisionReason", "")

    def refused(out: str) -> bool:
        decision, why = decided(out)
        return decision == "deny" and "hold " + HOLD_ID[:8] in why

    out = ask(HELD, "the hook answers a held call")
    check(refused(out), "a call held for an admin is refused, naming the hold", out)
    door.approved = True
    out = ask(HELD, "the hook answers the same call once approved")
    check(decided(out)[0] in (None, "allow"), "once an admin approves it, the same call runs", out)
    out = ask(HELD, "the hook answers the same call again")
    check(refused(out), "the approval does not let it run a second time", out)
    out = ask(ASKED, "the hook answers a hold no admin can approve")
    check(decided(out)[0] == "ask", "a hold no admin can approve is asked at the keyboard", out)


def check_windows_without_python(home: Path, env: dict, door: Fake):
    """What a new PC is: this machine's Pythons are on its PATH, so `elvar wire` gets one without them."""
    local = Path(env["LOCALAPPDATA"])
    ours = local / "Programs" / "Python"
    check(not list(ours.glob("Python3*")), "this user has no Python of their own yet", str(ours))
    system = Path(env["SYSTEMROOT"]) / "System32"
    bare = {k: v for k, v in env.items() if k.upper() != "PATH"}
    bare["PATH"] = os.pathsep.join(map(str, (system, system / "WindowsPowerShell" / "v1.0", local / "Microsoft" / "WindowsApps")))
    elvar = str(home / ".elvar" / "bin" / "elvar.cmd")
    settings = home / ".claude" / "settings.json"
    before = settings.read_text(encoding="utf-8")
    print(run(["cmd", "/c", elvar, "wire"], bare, "elvar wire with no Python to be found"))
    [python] = ours.glob("Python3*/python.exe")
    after = settings.read_text(encoding="utf-8")
    check(after != before and json.dumps(str(python))[1:-1].lower() in after.lower(),
          "Python was installed for this user, and Claude Code's hook runs on it", after)
    check_hook(home, bare, door)


def check_windows_uninstall(home: Path, env: dict):
    elvar = home / ".elvar"
    run(["cmd", "/c", str(elvar / "bin" / "elvar.cmd"), "uninstall"], env, "elvar uninstall")
    settings = home / ".claude" / "settings.json"
    check(not settings.exists() or "elvar" not in settings.read_text(encoding="utf-8").lower(),
          "no hook is left in settings.json")
    check(not (elvar / "lib" / "elvar").exists(), "the hook itself is gone")


def windows(door: Fake, home: Path, env: dict):
    import winreg
    shell = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    env["ELVAR_INSTALL_ORIGIN"] = door.url
    # the step's shell is PowerShell 7: its module path makes 5.1 load 7's modules, and then
    # Get-FileHash is not found. A person's 5.1 window has no such variable set.
    for k in [k for k in env if k.upper() == "PSMODULEPATH"]:
        del env[k]
    out = run(shell + ["-Command", "& ([scriptblock]::Create((irm '%s/install.ps1'))) "
                       "-Url '%s/mcp' -Name ci-smoke -NoBrowser" % (door.url, door.url)],
              env, "irm .../install.ps1 under Windows PowerShell")
    print(out)
    check_fetched(door, "install.ps1")
    elvar = home / ".elvar"
    bin_ = elvar / "bin"
    check_parts(elvar / "lib" / "elvar", "install.ps1")
    check((bin_ / "elvar.ps1").is_file() and (bin_ / "elvar.cmd").is_file(), "the CLI is installed",
          out)
    run(["cmd", "/c", str(bin_ / "elvar.cmd"), "version"], env, "the installed CLI starts")
    check_version(run(["cmd", "/c", str(bin_ / "elvar.cmd"), "status"], env, "elvar status"))
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
        path = winreg.QueryValueEx(key, "Path")[0]
    check(str(bin_).lower() in [p.rstrip("\\").lower() for p in path.split(";")],
          "the CLI's folder is on this user's PATH", path)
    check_connected(home, door)
    check_hook(home, env, door)


def check_windows_exit_code(tmp: Path, env: dict, door: Fake):
    """A setup of another product runs the file with -ExitCode and believes its exit code."""
    script = tmp / "install.ps1"
    script.write_bytes((PUBLIC / "install.ps1").read_bytes())
    file = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script),
            "-ExitCode"]
    run([*file, "-Origin", "http://example.test"], env, "a refused install.ps1 -ExitCode says so", code=1)
    run([*file, "-Url", door.url + "/mcp", "-NoBrowser"], env, "a finished install.ps1 -ExitCode says so")


def main() -> int:
    if WINDOWS and os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("refused: on Windows this installs into the real profile; CI only")
    door, served = Fake(), sorted(PUBLIC.rglob("*"))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("ELVAR_") and k not in ("CODEX_HOME", "XDG_CONFIG_HOME")}
    with tempfile.TemporaryDirectory(prefix="elvar-smoke-") as tmp:
        home = Path.home() if WINDOWS else Path(tmp) / "home"
        (home / ".cursor").mkdir(parents=True, exist_ok=True)  # an agent tool for it to wire
        (home / ".claude" / "projects").mkdir(parents=True, exist_ok=True)  # Claude Code was used here
        (windows if WINDOWS else posix)(door, home, env)
        check_bridge(home, env, door)
        check_refresh(home, env, door)
        check_update(home, env, door)
        if WINDOWS:
            check_windows_without_python(home, env, door)
            check_windows_uninstall(home, env)
            check_windows_exit_code(Path(tmp), env, door)
    door.shutdown()
    check(sorted(PUBLIC.rglob("*")) == served, "the folder that is served has no other file in it")
    print("PASS on %s" % sys.platform)
    return 0


if __name__ == "__main__":
    sys.exit(main())
