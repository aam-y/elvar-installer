#!/bin/sh
# connect.sh: connect this machine to Elvar with one command, then put the agent hook on it.
#
#     sh mantle/hook/connect.sh [--url https://.../mcp] [--org <slug>] [--name <name>] [--replace]
#                                    [--no-browser]
#
# macOS and Linux, one POSIX sh, beside install.sh. The device-code grant (RFC 8628 shaped) whose
# server half the door serves at connect/start and connect/poll.
# What it does:
#   1. asks the door for a code (connect/start), naming this machine (its short hostname, or
#      --name) and, with --org, the one place it may be approved into;
#   2. prints the code and the console page that approves it, opens that page in the browser when
#      it is talking to a person (a terminal; `open` on macOS, `xdg-open` on a Linux desktop; not
#      with --no-browser or ELVAR_NO_BROWSER=1), and waits: it polls at the interval
#      the door names (slower when the door says slow_down) until the code is approved, refused
#      or expired. Nothing is saved unless it is approved;
#   3. on approval writes the door token beside the token file (ELVAR_DOOR_TOKEN_FILE, default
#      ~/.elvar/agent-token) as <token file>.new, mode 0600 from the moment it exists, and never
#      prints it. The id of the business it is for goes beside it, in <token file>.new.business;
#   4. runs install.sh, beside this file, with the same door and that token. It keeps the web proxy
#      these requests went through, if any, for the hook, and makes one call the way the hook will.
#      Once Elvar has heard it, the token goes in its place and the hook on this user's Claude
#      Code, and sessions started after that ask Elvar before each tool call. If it does not arrive,
#      nothing is wired and this exits 4: a machine being connected again keeps its old connection
#      as it was, and a new one keeps the token alone.
#
# A machine that already holds a token file is refused before anything is asked: connecting it
# again makes a second machine. --replace overwrites the file (retire the old machine on the
# console's Machines page). The door must be https, except on this machine's own loopback (tests).
#
# A machine that `elvar connect` (mantle/bootstrap) gave a gateway key may hold this token too, for
# the same business only: the request names that business, and an answer for
# another saves nothing.
#
# No question is asked and nothing is typed here; the one act is a person's,
# approving the code in the console. Ctrl-C stops it, and nothing is saved.
#
# Output is plain ASCII on purpose: no box or tick glyphs, which some terminals and CI draw badly.
# POSIX sh and the python3 Claude Code's hooks already need; no other dependency.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
# Elvar's door, install.sh's DEFAULT_URL and the hook's DEFAULT_DOOR_URL.
URL="https://api.elvarsystems.co.uk/mcp"
ORG=""
NAME=""
REPLACE=0
NO_BROWSER="${ELVAR_NO_BROWSER:-0}"

usage() { sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --url) [ $# -ge 2 ] || { echo "connect.sh: --url needs a value" >&2; exit 64; }
           URL="$2"; shift ;;
    --url=*) URL="${1#--url=}" ;;
    --org) [ $# -ge 2 ] || { echo "connect.sh: --org needs a value" >&2; exit 64; }
           ORG="$2"; shift ;;
    --org=*) ORG="${1#--org=}" ;;
    --name) [ $# -ge 2 ] || { echo "connect.sh: --name needs a value" >&2; exit 64; }
            NAME="$2"; shift ;;
    --name=*) NAME="${1#--name=}" ;;
    --replace) REPLACE=1 ;;
    --no-browser) NO_BROWSER=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "connect.sh: unknown argument: $1" >&2; usage >&2; exit 64 ;;
  esac
  shift
done

[ -n "${HOME:-}" ] || { echo "connect.sh: HOME is unset" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || {
  echo "connect.sh: no python3 on PATH; the hook needs Python 3.9 or later" >&2; exit 1; }
python3 -I -c 'import sys, ssl; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null || {
  echo "connect.sh: python3 could not run, is older than 3.9 or has no ssl; Elvar needs 3.9 or later. On a Mac, install Apple's Command Line Tools, then try again" >&2
  exit 1; }

TOKEN_FILE="${ELVAR_DOOR_TOKEN_FILE:-$HOME/.elvar/agent-token}"
case "$TOKEN_FILE" in "~/"*) TOKEN_FILE="$HOME/${TOKEN_FILE#??}" ;; esac
NEW="$TOKEN_FILE.new"
OLD=0
if [ -e "$TOKEN_FILE" ] || [ -L "$TOKEN_FILE" ]; then OLD=1; fi
rm -f "$NEW" "$NEW.business" 2>/dev/null || :  # what a run that was cut off left

# Steps 1 to 3. The token exists only inside this program and in the 0600 file it writes.
python3 -I - "$URL" "$ORG" "$NAME" "$TOKEN_FILE" "$REPLACE" "$NO_BROWSER" <<'PY' || exit $?
import json, os, platform, re, socket, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request

url, org, name, token_file, replace, no_browser = sys.argv[1:7]
token_path = os.path.expanduser(token_file)
home = os.path.expanduser("~")
LOOPBACK = ("127.0.0.1", "::1", "localhost")
TOKEN_SHAPE = re.compile(r"^elvar_mcp_[A-Za-z0-9_-]{12,200}$")
ORG_ID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
LABEL = 11          # the width of the left column: every line lines up on it
TTY = sys.stdout.isatty()


def say(text=""):
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def row(label, value):
    say("  " + label.ljust(LABEL) + value)


def fail(text, code=1):
    if TTY:
        sys.stdout.write("\n")
    sys.stderr.write("\n  " + text.replace("\n", "\n  ") + "\n  Stuck? Write to help@elvarsystems.co.uk\n\n")
    sys.exit(code)


def shown_path(path):
    return "~" + path[len(home):] if home and path.startswith(home + os.sep) else path


def slug(text):
    # The name the plane keeps for this machine
    return re.sub(r"[^a-z0-9._-]+", "-", str(text or "").lower()).lstrip("._-")[:63]


parts = urllib.parse.urlsplit(url)
if parts.username or parts.password or not parts.hostname or not (
        parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK)):
    fail("Refused, nothing asked: the server address must be https (got %s)." % url, 64)
base = url.rstrip("/")

if os.path.lexists(token_path) and replace != "1":
    fail("This machine already has a token at %s.\n"
         "Connecting it again makes a second machine. Retire the old one on the console's\n"
         "Machines page, then run this again with --replace." % shown_path(token_path))

# The business of the gateway key this machine may hold, read before the door is asked.
gateway = [os.path.join(home, ".elvar", *f) for f in (("connect.json",), ("gateway", "key"))]
held = {}
if any(os.path.lexists(f) for f in gateway):
    try:
        with open(gateway[0], encoding="utf-8") as f:
            held = json.load(f)
    except (OSError, ValueError):
        held = {}
    if not isinstance(held, dict) or not ORG_ID.match(str(held.get("org_id"))):
        fail("Refused, nothing asked: this machine is connected through the gateway, and which\n"
             "business that is for cannot be read from %s.\n"
             "Run `elvar connect` again, then this." % shown_path(gateway[0]), 3)
    org = org or str(held.get("org_slug") or "")

# The token can be collected only once, so where it goes is proved writable before anything is
# asked: the folder made (0700) and a file made there and removed.
folder = os.path.dirname(token_path) or "."
probe = "%s.probe.%d" % (token_path, os.getpid())
try:
    if not os.path.isdir(folder):
        os.makedirs(folder, mode=0o700, exist_ok=True)
    os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0), 0o600))
    os.unlink(probe)
except OSError as e:
    fail("Refused, nothing asked: the token cannot be written to %s (%s).\n"
         "Fix that folder, or set ELVAR_DOOR_TOKEN_FILE to a file you own, and run this again."
         % (shown_path(token_path), e.strerror or e))

machine = slug(name or socket.gethostname().split(".")[0])
if not machine:
    fail("This machine's hostname gives no usable name. Run this again with --name <name>.", 64)
AGENT = "elvar-connect/1 (%s %s; python %s)" % (
    platform.system() or "unknown", platform.machine() or "unknown", platform.python_version())


class Unreachable(Exception):
    pass


def call(path, body):
    """(HTTP status, JSON object). A door that did not answer raises Unreachable."""
    req = urllib.request.Request(
        base + path, data=json.dumps(body).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "User-Agent": AGENT})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            status, raw = resp.status, resp.read(65536)
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read(65536)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Unreachable(str(getattr(e, "reason", e)))
    try:
        payload = json.loads(raw.decode("utf-8") or "{}")
    except ValueError:
        payload = {}
    return status, (payload if isinstance(payload, dict) else {})


def clean(value, keep=200):
    """What the door said, as plain printable text: no escape or control character reaches
    the terminal, however the answer was made."""
    return "".join(c for c in str(value if value is not None else "") if c.isprintable())[:keep]


def words(payload):
    return clean(payload.get("error_description") or payload.get("error") or "no reason given")


say()
say("  Connect this machine to Elvar")
say()
row("Machine", machine)
row("Server", clean(base))
say()

ask = {"name": machine}
if org:
    ask["org"] = org
try:
    status, start = call("/connect/start", ask)
except Unreachable as e:
    fail("The server did not answer (%s).\nCheck the address and the network, then run this again." % e)
if status == 429:
    fail("The server is busy: too many requests from this address. Wait a minute and run this again.")
code, device = start.get("user_code"), start.get("device_code")
if status != 200 or not isinstance(code, str) or not isinstance(device, str):
    fail("The server would not start a connection (HTTP %d: %s)." % (status, words(start)))
page = clean(start.get("verification_uri_complete") or start.get("verification_uri") or "", 500)
# Bounded whatever the door says: the plane caps a request at 30 minutes, and a poll is never
# further apart than a minute nor closer than a second.
MAX_EXPIRES_S, MAX_INTERVAL_S = 1800, 60
try:
    expires_in = min(MAX_EXPIRES_S, max(1, int(start.get("expires_in") or 600)))
    interval = min(MAX_INTERVAL_S, max(1, int(start.get("interval") or 5)))
except (TypeError, ValueError):
    expires_in, interval = 600, 5

row("Open", page)
row("Code", clean(code, 32))
say()


def open_page(link):
    """The page in the person's browser, when a person is at a terminal: never in a test or a
    pipeline, never anything but an https page (or this machine's own loopback), and never
    through a shell. A browser that will not start costs nothing: the page is printed above."""
    if not TTY or no_browser == "1" or not link:
        return False
    p = urllib.parse.urlsplit(link)
    if not (p.scheme == "https" or (p.scheme == "http" and p.hostname in LOOPBACK)):
        return False
    system = platform.system()
    if system == "Darwin":
        argv = ["open", link]
    elif system == "Linux" and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        argv = ["xdg-open", link]
    else:
        return False
    try:
        subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        return True
    except OSError:
        return False


if open_page(page):
    say("  The page is open in your browser.")
say("  Sign in, check the page shows this code, and approve it. It expires in %d minutes."
    % max(1, round(expires_in / 60)))
say()

deadline = time.monotonic() + expires_in
said_unreachable = False


def waiting(text):
    if TTY:
        sys.stdout.write("\r  " + "Waiting".ljust(LABEL) + text.ljust(40))
        sys.stdout.flush()


if not TTY:
    row("Waiting", "for approval")
try:
    while True:
        wake = time.monotonic() + interval
        while time.monotonic() < wake:
            left = int(deadline - time.monotonic())
            if left <= 0:
                break
            waiting("for approval, %d:%02d left" % (left // 60, left % 60))
            time.sleep(min(1.0, max(0.05, wake - time.monotonic())))
        if time.monotonic() >= deadline:
            fail("The code expired before it was approved. Nothing was saved.\n"
                 "Run this again for a new code.")
        try:
            status, answer = call("/connect/poll", {"device_code": device})
        except Unreachable as e:
            if not said_unreachable:
                said_unreachable = True
                if TTY:
                    sys.stdout.write("\n")
                row("", "the server did not answer (%s); still trying" % e)
            continue
        error = answer.get("error")
        if status == 200 and answer.get("access_token"):
            break
        if status >= 500 and answer.get("status") != "expired":
            # a door restarting or a proxy between deploys: not an answer about this code
            if not said_unreachable:
                said_unreachable = True
                if TTY:
                    sys.stdout.write("\n")
                row("", "the server answered HTTP %d; still trying" % status)
            continue
        if error == "authorization_pending":
            continue
        if error == "slow_down" or status == 429:
            try:
                interval = max(interval + 1, int(answer.get("interval") or interval + 5))
            except (TypeError, ValueError):
                interval += 5
            interval = min(MAX_INTERVAL_S, interval)
            continue
        if error == "access_denied":
            fail("Refused in the console. Nothing was saved on this machine.")
        if error == "expired_token":
            fail("The code is no longer valid (%s). Nothing was saved.\n"
                 "Run this again for a new code." % words(answer))
        fail("The server answered HTTP %d (%s). Nothing was saved." % (status, words(answer)))
except KeyboardInterrupt:
    fail("Stopped. Nothing was saved on this machine.", 130)

token = answer.get("access_token")
if not isinstance(token, str) or not TOKEN_SHAPE.match(token):
    fail("The approval came back without a token this hook can use. Nothing was saved.\n"
         "Retire the machine on the console's Machines page and run this again.")

# One machine, one business. A door that does not send the id yet still names the business.
business = answer.get("org_id")
business = business if isinstance(business, str) and ORG_ID.match(business) else None
if held and (business != held["org_id"] if business
             else not held.get("org_slug") or answer.get("org_slug") != held["org_slug"]):
    fail("This was approved into another business than the one this machine's gateway key is for.\n"
         "Nothing was saved. Retire the new machine on that business's Machines page.", 3)


def keep(path, text):
    """Written 0600 from its first byte, beside the target, then moved over it in one step."""
    tmp = "%s.tmp.%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


# beside the token file, not over it: install.sh moves it there once Elvar has heard this machine
keep(token_path + ".new", token)
if business:
    keep(token_path + ".new.business", business)
del token

if TTY:
    waiting("approved")
    sys.stdout.write("\n")
else:
    row("Waiting", "approved")
say()
row("Connected", clean(answer.get("org_slug") or "approved", 64))
if answer.get("nhi"):
    row("Identity", clean(answer["nhi"], 128))
until = clean(answer.get("expires_at") or "", 10)
row("Token", "%s%s (0600)%s" % (
    "to replace " if os.path.lexists(token_path) else "", shown_path(token_path),
    ", valid until " + until if until else ""))
say()
PY

# However this ends, the new token is not left lying: it is this machine's when there was no other,
# and otherwise the old one stays.
settle() {
  if [ -e "$NEW" ] && [ "$OLD" -eq 0 ]; then
    rm -f "$TOKEN_FILE.business"
    mv -f "$NEW" "$TOKEN_FILE"
    if [ -e "$NEW.business" ]; then mv -f "$NEW.business" "$TOKEN_FILE.business"; fi
  fi
  rm -f "$NEW" "$NEW.business"
}
trap settle EXIT
trap 'exit 130' INT TERM HUP

# Step 4: the hook, through install.sh as it is. Its lines are shown indented under one heading.
echo "  Installing the hook"
if out="$(sh "$HERE/install.sh" --url "$URL" --check --new-token "$NEW" 2>&1)"; then rc=0; else rc=$?; fi
printf '%s\n' "$out" | sed -e 's/^install\.sh: //' -e 's/^/    /'
echo
if [ "$rc" -ne 0 ] && [ "$OLD" -eq 1 ] && [ -e "$NEW" ]; then
  echo "  This machine keeps the connection it had. The new one was dropped: retire it on the" >&2
  echo "  console's Machines page. Why, and what to do, is just above." >&2
  echo >&2
  exit "$rc"
fi
if [ "$rc" -eq 4 ]; then
  echo "  Elvar does not hear this machine, so nothing was wired. What to do is just above." >&2
  echo >&2
  exit 4
fi
if [ "$rc" -ne 0 ]; then
  echo "  The token is saved, but the hook was not installed. Fix what is said above, then run:" >&2
  echo "    sh $HERE/install.sh --url $URL --check" >&2
  echo >&2
  exit "$rc"
fi
echo "  Done. In new Claude Code sessions on this machine, Elvar is asked before each tool call."
echo
