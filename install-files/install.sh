#!/bin/sh
# install.sh: put the Elvar agent hook on this machine's Claude Code, for this user only.
#
#     sh mantle/hook/install.sh [--url https://.../mcp] [--check]    install, or bring up to date
#     sh mantle/hook/install.sh --uninstall                 take every trace of it out
#
# macOS and Linux, one POSIX sh. install_mac.sh stays as the name older instructions use: it
# only execs this. Governed V1, slice S3 (the governed-v1 plan of 14 Nov 2026). What it does:
#   1. refuses unless the door token file (ELVAR_DOOR_TOKEN_FILE, default ~/.elvar/agent-token)
#      exists, is this user's and is 0600 or narrower. Without it the hook refuses EVERY tool call
#      in every session, so installing first would lock this user's Claude Code out of its tools.
#      The console's Machines -> Register issues the token (it shows it once, with the line that
#      says where to save it); provision_agent_token.py, beside this file, mints one by hand;
#   2. copies elvar_agent_hook.py and elvar_agent_hook.py_run.py, which runs it, to
#      ~/.elvar/bin/, with elvar_hook_hold.py, which keeps the hook's connection open between calls;
#   3. writes to ~/.elvar/hook.conf (0600) what the hook will not take from its environment, since
#      a repository's settings can set that: the door, when it is not Elvar's own, and the web
#      proxy this shell (or, on a Mac, this computer's settings) names for the door, the one
#      connect.sh's own requests went through. None named, and none is kept. A sign-in in the
#      proxy's address goes into that file with it and is never printed;
#   4. merges claude-code/hooks.snippet.json into the USER settings, ~/.claude/settings.json, and
#      nowhere else. Never a repository's .claude/settings.json: that would put the hook on every
#      lane that checks the repository out, runners included, which hold no token and would have
#      every call refused. The merge is idempotent (the hook's entries are found by its file name,
#      taken out and put back), writes nothing when nothing changes, and keeps a dated backup of
#      the file it replaces.
#
# All of it is made ready in a folder of its own (~/.elvar/new.<pid>) and put in place at the end.
# With --check, as connect.sh and `elvar setup` run it, one call is first made to the door from
# there, by the hook itself with the token, the door and the proxy it is about to have. If Elvar
# does not hear it, this says why, puts nothing in place and exits 4: a computer that was connected
# is governed as it was, and a new one is not given a hook that refuses every call. --new-token
# <file> is connect.sh's: the token it has just been given, moved over the old one only then.
#
# No question is asked and nothing is typed to confirm. Live sessions are not
# covered: the hook binds the sessions started after it is installed.
#
# --uninstall takes the hook's entries and its env keys out of ~/.claude/settings.json (with a
# backup) and deletes the two files from ~/.elvar/bin. It keeps the token file and the hook's
# state directory, so a reinstall picks up where it was; delete those by hand to forget them.
#
# POSIX sh and the python3 Claude Code's hooks already need; no other dependency.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
HOOK_SRC="$HERE/elvar_agent_hook.py"
SNIPPET="$HERE/claude-code/hooks.snippet.json"
# Elvar's door, the hook's own DEFAULT_DOOR_URL.
DEFAULT_URL="https://api.elvarsystems.co.uk/mcp"
URL="$DEFAULT_URL"
MODE=install
CHECK=0
NEW_TOKEN=""

usage() { sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --uninstall) MODE=uninstall ;;
    --check) CHECK=1 ;;
    --new-token) [ $# -ge 2 ] || { echo "install.sh: --new-token needs a file" >&2; exit 64; }
                 NEW_TOKEN="$2"; shift ;;
    --url) [ $# -ge 2 ] || { echo "install.sh: --url needs a value" >&2; exit 64; }
           URL="$2"; shift ;;
    --url=*) URL="${1#--url=}" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: unknown argument: $1" >&2; usage >&2; exit 64 ;;
  esac
  shift
done

[ -n "${HOME:-}" ] || { echo "install.sh: HOME is unset" >&2; exit 1; }
# `elvar setup --python` (an update a timer started): that interpreter, not whatever `python3` this PATH has
[ -z "${ELVAR_PYTHON:-}" ] || python3() { "$ELVAR_PYTHON" "$@"; }
command -v python3 >/dev/null 2>&1 || {
  echo "install.sh: no python3 on PATH; the hook needs Python 3.9 or later" >&2; exit 1; }
python3 -I -c 'import sys, ssl; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null || {
  echo "install.sh: python3 could not run, is older than 3.9 or has no ssl; Elvar needs 3.9 or later. On a Mac, install Apple's Command Line Tools, then try again" >&2
  exit 1; }

SETTINGS="$HOME/.claude/settings.json"
BIN="$HOME/.elvar/bin"
TOKEN_FILE="${ELVAR_DOOR_TOKEN_FILE:-$HOME/.elvar/agent-token}"
case "$TOKEN_FILE" in "~/"*) TOKEN_FILE="$HOME/${TOKEN_FILE#??}" ;; esac

# The merge into the settings, or out of them. `settings_edit try` writes nothing: it only refuses
# what the real one would.
settings_edit() {
python3 -I - "$SETTINGS" "$SNIPPET" "$URL" "$MODE" "${ELVAR_DOOR_TOKEN_FILE:-}" "${1:-}" <<'PY'
import json, os, re, shlex, shutil, subprocess, sys, time

settings, snippet, url, mode, token_file, only = sys.argv[1:7]
MARK = "elvar_agent_hook.py"
# the desktop app's program: its entries make way, so that a call is never asked about twice
APP = re.compile(r"/elvar-hook(?=$|[\"'\s])")
OUR_ENV = ("ELVAR_DOOR_URL", "ELVAR_AGENT_HOOK_SOURCE", "ELVAR_DOOR_TOKEN_FILE")


def die(msg):
    sys.stderr.write("install.sh: refused, nothing changed: %s\n" % msg)
    sys.exit(1)


if os.path.islink(settings):
    die("%s is a symlink; this installer writes only a user settings file it owns" % settings)
try:
    with open(settings, encoding="utf-8") as f:
        text = f.read()
except FileNotFoundError:
    text = None
try:
    current = json.loads(text) if text and text.strip() else {}
except ValueError as exc:
    die("%s is not valid JSON (%s); fix it or move it aside" % (settings, exc))
if not isinstance(current, dict):
    die("%s is not a JSON object" % settings)

new = json.loads(json.dumps(current))
hooks = new.get("hooks") if isinstance(new.get("hooks"), dict) else {}
if "hooks" in new and not isinstance(new["hooks"], dict):
    die("%s has a `hooks` that is not an object" % settings)

# Take ours out, wherever they are: a group left with no hook of its own goes with them.
had_skill = False
for event in list(hooks):
    groups = hooks[event] if isinstance(hooks[event], list) else []
    kept = []
    for group in groups:
        inner = group.get("hooks") if isinstance(group, dict) else None
        if not isinstance(inner, list):
            kept.append(group)
            continue
        mine = [h for h in inner if isinstance(h, dict)
                and (MARK in str(h.get("command", "")) or APP.search(str(h.get("command", ""))))]
        had_skill = had_skill or bool(mine) and event == "PreSkillShellCommand"
        if not mine:
            kept.append(group)
        elif len(mine) < len(inner):
            kept.append(dict(group, hooks=[h for h in inner if h not in mine]))
    if kept:
        hooks[event] = kept
    else:
        del hooks[event]
env = new.get("env") if isinstance(new.get("env"), dict) else {}
for k in OUR_ENV:
    env.pop(k, None)

if mode == "install":
    with open(snippet, encoding="utf-8") as f:
        snip = json.load(f)
    # Full paths: a repository's env settings could set PATH or HOME for the session's hooks.
    python = shlex.quote(getattr(sys, "_base_executable", "") or sys.executable)
    if os.environ.get("ELVAR_KEEP_PYTHON"):  # a refresh: the one already named, while it runs
        for groups in (current.get("hooks") or {}).values():
            for h in (h for g in groups if isinstance(g, dict) for h in g.get("hooks") or [] if isinstance(h, dict)):
                try:
                    said = shlex.split(str(h.get("command", "")))
                except ValueError:
                    continue
                for before, flag, script in zip(said, said[1:], said[2:]):  # the line may begin with `unset ...;`
                    if (flag == "-I" and MARK in script and os.path.isabs(before)
                            and os.path.isfile(before) and os.access(before, os.X_OK)):
                        python = shlex.quote(before)
    hook = shlex.quote(os.path.expanduser("~/.elvar/bin/elvar_agent_hook.py_run.py"))
    for groups in snip["hooks"].values():
        for h in (h for group in groups for h in group["hooks"]):
            h["command"] = h["command"].replace("python3 -I", python + " -I").replace(
                '"$HOME/.elvar/bin/elvar_agent_hook.py_run.py"', hook)
            # The path above goes when that Python is upgraded away; say what to do, not only refuse.
            h["command"] = h["command"].replace(
                " || exit 2", " || { [ -x %s ] || echo %s >&2; exit 2; }" % (python, shlex.quote(
                    "Elvar: the Python this hook runs with is gone, so calls are refused. "
                    "Run the Elvar installer again.")))
    # An event Claude Code has from 2.1.332. An older one warns at every start about an event it does not
    # know, so ask first (elvar_wire_edits.py does the same).
    exe, said = shutil.which("claude"), ""
    if exe and os.path.isabs(exe) and only != "try":  # not one found in the working folder
        try:
            said = subprocess.run([exe, "--version"], stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=20, check=False).stdout
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    m = re.match(r"\s*(\d+)\.(\d+)\.(\d+)", said)
    if tuple(map(int, m.groups())) >= (2, 1, 332) if m else had_skill:
        snip["hooks"]["PreSkillShellCommand"] = [dict(g, matcher="Bash|PowerShell") for g in snip["hooks"]["PreToolUse"]]
    for event, groups in snip["hooks"].items():
        hooks.setdefault(event, []).extend(groups)
    env.update(snip["env"])
    env["ELVAR_DOOR_URL"] = url
    env["ELVAR_AGENT_HOOK_SOURCE"] = "user"
    if token_file:
        env["ELVAR_DOOR_TOKEN_FILE"] = token_file

if hooks:
    new["hooks"] = hooks
else:
    new.pop("hooks", None)
if env:
    new["env"] = env
else:
    new.pop("env", None)

if only == "try":
    sys.exit(0)
if new == current:
    print("install.sh: %s already %s; nothing written."
          % (settings, "holds the hook" if mode == "install" else "holds no Elvar hook"))
    sys.exit(0)

os.makedirs(os.path.dirname(settings), exist_ok=True)
mode_bits = 0o600
if text is not None:
    mode_bits = os.stat(settings).st_mode & 0o777
    backup = "%s.elvar-backup-%s" % (settings, time.strftime("%Y%m%dT%H%M%S"))
    n = 0
    while os.path.lexists(backup + ("" if n == 0 else ".%d" % n)):
        n += 1
    backup += "" if n == 0 else ".%d" % n
    # 0600 from its first byte, never through a link, never over a file: settings can hold
    # secrets of their own, and a copy must not be wider than this user
    with open(settings, "rb") as src:
        data = src.read()
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as dst:
        dst.write(data)
    print("install.sh: the previous settings are kept at %s" % backup)
tmp = "%s.tmp.%d" % (settings, os.getpid())
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode_bits)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write(json.dumps(new, indent=2) + "\n")
os.replace(tmp, settings)
print("install.sh: %s %s" % (settings, "now runs the Elvar hook on every event"
                             if mode == "install" else "no longer runs the Elvar hook"))
PY
}

if [ "$MODE" = install ]; then
  USE="${NEW_TOKEN:-$TOKEN_FILE}"
  # The hook's own check of the token file, so the installer and the hook can never disagree.
  # It reads the file and prints only why it is refused, never the token.
  ELVAR_DOOR_TOKEN_FILE="$USE" python3 -I - "$HOOK_SRC" <<'PY' || exit 1
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("elvar_agent_hook_install", sys.argv[1])
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)
hook._own_home = lambda: os.path.expanduser("~")  # the home being installed into
token, problem = hook._token_file()
if problem:
    sys.stderr.write("install.sh: refused, nothing changed: %s.\n"
                     "  Register this machine in the console (Machines); it shows the "
                     "token once. Save that token to the file above (chmod 600) and run this "
                     "again.\n" % problem)
    sys.exit(1)
PY
  settings_edit try  # a settings file that would be refused is, before anything is made
  if [ ! -d "$HOME/.elvar" ]; then mkdir -p "$HOME/.elvar"; chmod 700 "$HOME/.elvar"; fi
  STAGE="$HOME/.elvar/new.$$"
  rm -rf "$STAGE"
  trap 'rm -rf "$STAGE"' EXIT
  trap 'exit 130' INT TERM HUP
  # An .elvar of its own: the hook reads hook.conf from the .elvar it runs in (_own_home), so the
  # call below is the installed hook's own, with nothing said to it that a session would not say.
  mkdir "$STAGE"
  chmod 700 "$STAGE"
  mkdir "$STAGE/.elvar" "$STAGE/.elvar/bin"
  cp "$HOOK_SRC" "$STAGE/.elvar/bin/elvar_agent_hook.py"
  cp "$HERE/elvar_agent_hook.py_run.py" "$STAGE/.elvar/bin/elvar_agent_hook.py_run.py"
  cp "$HERE/elvar_hook_hold.py" "$STAGE/.elvar/bin/elvar_hook_hold.py"
  chmod 644 "$STAGE/.elvar/bin/elvar_hook_hold.py"
  chmod 644 "$STAGE/.elvar/bin/elvar_agent_hook.py" "$STAGE/.elvar/bin/elvar_agent_hook.py_run.py"
  # What it says of hook.conf goes to `said`, shown once that file is in place; `keep` is made
  # when it differs from the one there is.
  python3 -I - "$HOOK_SRC" "$HOME/.elvar/hook.conf" "$URL" "$DEFAULT_URL" "$STAGE" "$CHECK" <<'PY'
import importlib.util, json, os, sys, urllib.parse, urllib.request
source, path, url, default, stage, check = sys.argv[1:7]
spec = importlib.util.spec_from_file_location("elvar_agent_hook_install", source)
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)
hook._own_home = lambda: os.path.expanduser("~")  # the home being installed into
old, _ = hook._hook_conf()  # nothing of a file the hook would refuse is carried over
# what else it says (the app keeps things there too) stays, unless this is another door than before
same = url in (default, old.get("door_url") or default)
conf = {k: v for k, v in old.items() if k not in ("door_url", "proxy")} if same else {}
if url != default:
    conf["door_url"] = url

# What urlopen, and so the connect step, does with this door: the same two functions.
door = urllib.parse.urlsplit(url)
named = None
if door.hostname not in hook.LOOPBACK and not urllib.request.proxy_bypass(door.netloc):
    named = urllib.request.getproxies().get(door.scheme)
proxy = hook._proxy(named)
needless = hook._proxy_needless(url, proxy) if proxy else None
if needless:
    print("install.sh: %s" % needless)
    proxy = named = None
if proxy:
    conf["proxy"] = named
elif named:
    print("install.sh: the proxy set here for %s is not one the hook can use (it takes "
          "http://host:port), so none is kept" % door.hostname)

# With no --check nothing is tried, so a shell that says nothing of a proxy takes none away.
untried = None
if check == "0" and not proxy and not urllib.request.getproxies().get(door.scheme):
    untried = hook._proxy(old.get("proxy"))
if untried:
    conf["proxy"] = old["proxy"]

said = []
if url != default:
    said.append("%s names the server %s (0600)" % (path, url))
if proxy:
    said.append("%s names the proxy %s:%d%s (0600)" % (
        path, proxy["host"], proxy["port"], ", with its sign-in" if proxy["auth"] else ""))
elif untried:
    said.append("no proxy is set here, so %s keeps %s:%d, not tried now (--check tries it)" % (
        path, untried["host"], untried["port"]))
elif old.get("proxy"):
    said.append("no proxy is set here now, so the one kept in %s is gone" % path)
files = {os.path.join(".elvar", "hook.conf"): json.dumps(conf),
         "said": "".join("install.sh: %s\n" % line for line in said)}
if conf != old:
    files["keep"] = ""
for name, text in files.items():
    fd = os.open(os.path.join(stage, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
PY

  # The token and hook.conf, each by one rename; Ctrl-C cannot come between them.
  put_in_place() {
    trap '' INT TERM HUP
    if [ -n "$NEW_TOKEN" ]; then
      rm -f "$TOKEN_FILE.business"  # an old business is never left beside a new token
      mv -f "$NEW_TOKEN" "$TOKEN_FILE"
      if [ -e "$NEW_TOKEN.business" ]; then mv -f "$NEW_TOKEN.business" "$TOKEN_FILE.business"; fi
    fi
    if [ -e "$STAGE/keep" ]; then mv -f "$STAGE/.elvar/hook.conf" "$HOME/.elvar/hook.conf"; fi
    cat "$STAGE/said"
  }
  if [ "$CHECK" -eq 1 ]; then
    # the Python and the door the settings below give the hook
    PY="$(python3 -I -c 'import sys; print(getattr(sys, "_base_executable", "") or sys.executable)')"
    ELVAR_DOOR_TOKEN_FILE="$USE" ELVAR_DOOR_URL="$URL" \
      "$PY" -I "$STAGE/.elvar/bin/elvar_agent_hook.py_run.py" check || {
      if [ "$HERE" = "$HOME/.elvar/lib/elvar" ]; then
        CONNECT="$HOME/.elvar/bin/elvar connect"; AGAIN="$HOME/.elvar/bin/elvar setup"
      else
        CONNECT="sh $HERE/connect.sh"; AGAIN="sh $HERE/install.sh --url $URL --check"
      fi
      echo "NOT WORKING YET. Elvar did not hear this computer, so no agent tool was given the hook."
      if [ -n "$NEW_TOKEN" ] && [ ! -e "$TOKEN_FILE" ]; then
        put_in_place  # nothing was here to protect, and a token can be collected only once
        echo "  The sign-in is kept, so this can be finished without another approval."
      else
        echo "  What was here is as it was: the settings, the token and hook.conf."
        if [ -n "$NEW_TOKEN" ]; then AGAIN="$CONNECT --url $URL --replace"; fi
      fi
      echo "  If this network goes out through a web proxy, name it first:"
      echo "    export https_proxy=http://<proxy host>:<port>"
      echo "  Then run: $AGAIN"
      echo "  If it said above that this computer is disconnected, run instead: $CONNECT --url $URL --replace"
      exit 4; }
  fi
  put_in_place
  if [ ! -d "$BIN" ]; then mkdir -p "$BIN"; chmod 700 "$BIN"; fi
  rm -rf "$BIN/__pycache__"  # a reinstall trusts no compiled file that was there
  mv -f "$STAGE/.elvar/bin/elvar_agent_hook.py" "$BIN/elvar_agent_hook.py"
  mv -f "$STAGE/.elvar/bin/elvar_agent_hook.py_run.py" "$BIN/elvar_agent_hook.py_run.py"
  mv -f "$STAGE/.elvar/bin/elvar_hook_hold.py" "$BIN/elvar_hook_hold.py"
fi

settings_edit

if [ "$MODE" = uninstall ]; then
  rm -f "$BIN/elvar_agent_hook.py" "$BIN/elvar_agent_hook.py_run.py" "$BIN/elvar_hook_hold.py"
  rm -rf "$BIN/__pycache__"
  # Nothing here goes out through the proxy any more, and its sign-in is a password.
  python3 -I - "$HOOK_SRC" "$HOME/.elvar/hook.conf" <<'PY' || echo "install.sh: ~/.elvar/hook.conf was not changed"
import importlib.util, json, os, sys
source, path = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("elvar_agent_hook_install", source)
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)
hook._own_home = lambda: os.path.expanduser("~")
conf, _ = hook._hook_conf()  # a file the hook would refuse is left as it is
if "proxy" in conf:
    del conf["proxy"]
    new = "%s.new.%d" % (path, os.getpid())
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(conf))
    os.replace(new, path)
    print("install.sh: the proxy is gone from %s" % path)
PY
  echo "install.sh: uninstalled. The token file, ~/.elvar/hook.conf and ~/.elvar/agent-hook are kept."
else
  echo "install.sh: installed for $(id -un), server $URL. Start a new Claude Code session;"
  echo "  sessions already running are not covered. To run one session without Elvar, a person"
  echo "  launches it with ELVAR_GOVERNED=off; to take it all out: install.sh --uninstall."
fi
