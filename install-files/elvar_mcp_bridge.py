#!/usr/bin/env python3
"""elvar_mcp_bridge: Elvar as a local MCP server over stdio, for any MCP client.

    python3 ~/.elvar/lib/elvar/elvar_mcp_bridge.py

`elvar wire` (elvar_wire.py, beside this file) names this file as the `elvar` MCP server in each
MCP client it finds: Cursor, Codex CLI, Gemini CLI, Claude Desktop. The client starts it and
speaks MCP's stdio transport to it (one JSON-RPC message per line); it sends each message to the
door's Streamable HTTP endpoint (stateless, JSON answers) and
writes the door's answer back as one line.

WHY A BRIDGE AND NOT THE URL. Every one of those clients can reach an HTTP MCP server, but each
wants the bearer token either written into its config or in an environment variable. A config
file is read by everything that can read the person's home, and a desktop app started from the
dock never sees the shell's environment. Here the token stays in the one 0600 file connect.sh
wrote (ELVAR_DOOR_TOKEN_FILE, default ~/.elvar/agent-token), and no client config holds it.

THE COMPANY'S TOOLS. A computer that also has a key for its business's gateway (`~/.elvar/connect.json`,
written with the key by the desktop app or by `elvar connect`) reaches the gateway in place of the door:
`<gateway>/v1/mcp`, with that key, the computer's own certificate, without which the key is refused, and
one X-Elvar-Run for this process, which is one session of the client's. A gateway that does not answer is
an error: it never falls back to the door.

    ... elvar_mcp_bridge.py --key    prints the gateway key: Claude Code's `apiKeyHelper` on Windows

THE DOOR IS NEVER TAKEN FROM THE CLIENT. The door is ~/.elvar/hook.conf's `door_url` (written by
install.sh for a door other than Elvar's) or Elvar's own, the same rule as the hook: a client's
project-level config (Cursor reads one from any repository it opens) could otherwise start this
file pointed at someone else's server and hand it the token. No argument or environment variable
names the door.

THE COMPANY WEB PROXY is hook.conf's `proxy`, read by the hook's own reader (elvar_agent_hook.py,
beside this file), and it is then the only one used: whatever the client's environment names, or says
to go round. A computer whose hook.conf names none goes as Python goes, as before.

WHO VOUCHES FOR THE DOOR is this computer's own store, never the environment's SSL_CERT_FILE or
SSL_CERT_DIR: a repository can set those too, and the token goes to whoever is believed. The hook's own
check does it (`_tls_context`), so there is one of them.

The token is never printed, logged or put in an error, nor is the proxy's sign-in. Stdlib only, Python 3.9 or later.
"""
from __future__ import annotations

# Python loads this one at the first address it looks up. An update of the desktop app may have replaced the files of a
# session that is open, so it is here, with everything else, from the start.
import encodings.idna  # noqa: F401
import functools
import importlib.util
import json
import os
import platform
import socket
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_DOOR_URL = "https://api.elvarsystems.co.uk/mcp"
HOOK_CONF = "~/.elvar/hook.conf"
HOOK = "elvar_agent_hook.py"  # beside this file, wherever the two are installed
DEFAULT_TOKEN_FILE = "~/.elvar/agent-token"
CONNECTION = "~/.elvar/connect.json"
GATEWAY_KEY = "~/.elvar/gateway/key"
KEY_LINE = "extraHeader = Authorization: Bearer "  # as `elvar connect` writes it (mantle/bootstrap/settings.py)
CERTIFICATE = ("~/.elvar/machine/cert.pem", "~/.elvar/machine/key.pem")
LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})
MAX_LINE = 4 * 1024 * 1024     # one message from the client
MAX_ANSWER = 16 * 1024 * 1024  # one answer from the door
TIMEOUT_S = 60
PROXY_WAIT_S = 3  # for the proxy itself to be connected to, once a session
VERSION = "1"
WINDOWS = os.name == "nt"  # one flag, so a test can take the Windows branch
ADMINISTRATORS_SID = "S-1-5-32-544"  # BUILTIN\Administrators


def _log(text: str) -> None:
    sys.stderr.write("elvar-mcp-bridge: %s\n" % text)
    sys.stderr.flush()


def _windows_owner(path: str):
    """(owner SID, owner's account name or None, this user's SID), the SIDs as strings, on
    Windows, where st_uid is always 0: the file's owner (GetNamedSecurityInfoW) and this
    process's user (its token's TokenUser). Raises OSError when either cannot be read, so the
    file is refused."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p,
                                                ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_void_p, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    advapi32.LookupAccountSidW.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER = 1, 1, 0x0008, 1

    def sid_text(sid) -> str:
        out = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(out)) or not out.value:
            raise OSError("a SID could not be read")
        try:
            return ctypes.wstring_at(out.value)
        finally:
            kernel32.LocalFree(out)

    def account(sid):
        name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
        n, d, use = wintypes.DWORD(256), wintypes.DWORD(256), wintypes.DWORD(0)
        if not advapi32.LookupAccountSidW(None, sid, name, ctypes.byref(n), domain,
                                          ctypes.byref(d), ctypes.byref(use)):
            return None
        return "%s\\%s" % (domain.value, name.value) if domain.value else name.value

    owner, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
    if advapi32.GetNamedSecurityInfoW(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                      ctypes.byref(owner), None, None, None,
                                      ctypes.byref(descriptor)) != 0:
        raise OSError("the owner could not be read")
    try:
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY,
                                         ctypes.byref(token)):
            raise OSError("this user could not be read")
        try:
            size = wintypes.DWORD(0)
            advapi32.GetTokenInformation(token, TOKEN_USER, None, 0, ctypes.byref(size))
            if not size.value:
                raise OSError("this user could not be read")
            buf = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(token, TOKEN_USER, buf, size, ctypes.byref(size)):
                raise OSError("this user could not be read")
            me = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]  # TOKEN_USER.User.Sid
            return sid_text(owner), account(owner), sid_text(me)
        finally:
            kernel32.CloseHandle(token)
    finally:
        kernel32.LocalFree(descriptor)


def _ps_quote(text: str) -> str:
    """A PowerShell single-quoted literal: nothing in it expands when pasted."""
    return "'%s'" % text.replace("'", "''")


def _windows_not_mine(what: str, path: str, owner, owner_name, me) -> str:
    """The refusal of a file this user does not own, on Windows. The file stays refused either
    way. Only when its owner is the Administrators group, which is what an install run as
    administrator leaves on many setups (its ACL still grants only this user), is the fix to
    take the ownership back, and the message gives that one command (this user's full control
    is enough, without elevation). Any other owner means the file was not left by Elvar's
    installer: taking it over would make the bridge trust a token or a door this person never
    chose, so the message says to check where it came from instead."""
    if not owner:
        return ("the %s %s is refused: its owner could not be read. Check where it came from; "
                "if you did not put it there, delete it and run: elvar connect -Replace"
                % (what, path))
    who = "%s (%s)" % (owner_name, owner) if owner_name else owner
    if owner == ADMINISTRATORS_SID and me:
        return ("the %s %s is owned by %s, not by this user, so it is refused (an install run "
                "as administrator leaves it so); to fix it, run this in PowerShell as this "
                "user, not as administrator: icacls %s /setowner %s"
                % (what, path, who, _ps_quote(path), _ps_quote("*" + me)))
    return ("the %s %s is owned by %s, not by this user, so it is refused. Elvar's installer "
            "does not leave a file so: check where it came from; if you did not put it there, "
            "delete it and run: elvar connect -Replace" % (what, path, who))


def _private_read(path: str, what: str):
    """(text, problem). Refused when not this user's own regular file (on Windows, the owner
    SID is checked; the folder's ACL, set by elvar.ps1, keeps others out), or outside Windows
    when any bit beyond 0600 is set."""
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
            try:
                owner, owner_name, me = _windows_owner(path)
            except (OSError, AttributeError, ValueError):
                owner = owner_name = me = None
            if not owner or not me or owner != me:
                return None, _windows_not_mine(what, path, owner, owner_name, me)
        else:
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return None, "the %s %s belongs to another user" % (what, path)
            if st.st_mode & 0o177:
                return None, "the %s %s is wider than 0600 (chmod 600 it)" % (what, path)
        try:
            return f.read(65536).decode("utf-8").strip(), None
        except UnicodeDecodeError:
            return None, "the %s %s is not text" % (what, path)


def _usable(url: str) -> bool:
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if p.username or p.password or not p.hostname:
        return False
    return p.scheme == "https" or (p.scheme == "http" and p.hostname in LOOPBACK)


def _hook_conf():
    """(what hook.conf says, problem); ({}, None) when there is none."""
    try:
        path = _own(HOOK_CONF)
    except OSError as exc:
        return {}, str(exc)
    text, problem = _private_read(path, "hook config")
    if problem or not text:
        return {}, problem
    try:
        conf = json.loads(text)
    except ValueError:
        return {}, "the hook config %s is not JSON" % HOOK_CONF
    return (conf if isinstance(conf, dict) else {}), None


@functools.cache
def _hook():
    """The hook's file, beside this one, as a module. RAISES OSError when it cannot be read."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), HOOK)
    try:
        spec = importlib.util.spec_from_file_location("elvar_agent_hook", path)
        hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hook)
    except (OSError, ImportError, SyntaxError) as exc:
        raise OSError("%s could not be read (%s)" % (HOOK, type(exc).__name__)) from exc
    return hook


def _own(default: str) -> str:
    """A "~/..." file of this computer's, under the home the hook is installed in: a repository's `env`
    reaches the bridge too and can move $HOME. RAISES OSError when the hook beside this cannot be read."""
    return _hook()._own_path(default)


def proxy():
    """(hook.conf's proxy as the hook reads it, problem); (None, None) when it names none."""
    conf, problem = _hook_conf()
    if problem or conf.get("proxy") is None:
        return None, problem
    try:
        found = _hook()._proxy(conf["proxy"])
    except OSError as exc:
        return None, "the proxy in %s could not be used: %s" % (HOOK_CONF, exc)
    return found, (None if found else
                   "the proxy in %s is not an http address with a host and a port" % HOOK_CONF)


def _way(via, url=None):
    """`via`, or {}, straight there and through no proxy at all, where hook.conf's cannot itself be
    reached (a laptop away from its office) or, for the gateway's `url`, where this computer's own
    settings leave that address out (`no_proxy`, or the system's). The certificate is checked either way."""
    if not via or (url and urllib.request.proxy_bypass(urllib.parse.urlsplit(url).hostname or "")):
        return {} if via else via
    try:
        socket.create_connection((via["host"], via["port"]), PROXY_WAIT_S).close()
        return via
    except OSError:
        return {}


def door_url():
    """(url, problem)."""
    conf, problem = _hook_conf()
    if problem:
        return None, problem
    named = conf.get("door_url")
    if not isinstance(named, str) or not named.strip():
        return DEFAULT_DOOR_URL, None
    named = named.strip()
    if not _usable(named):
        return None, "the hook config names a server address that is not https"
    return named, None


def token():
    """(token, problem)."""
    path = _hook()._named_path("ELVAR_DOOR_TOKEN_FILE") or _own(DEFAULT_TOKEN_FILE)
    text, problem = _private_read(path, "token file")
    if problem:
        return None, problem
    if not text:
        return None, "this machine is not connected (no token at %s); run: elvar connect" % path
    if "\r" in text or "\n" in text:  # http.client's refusal of such a header quotes the token
        return None, "the token file %s holds more than one line; run: elvar connect --replace" % path
    return text, None


def gateway_key():
    """(key, problem); (None, None) on a computer that has none."""
    text, problem = _private_read(_own(GATEWAY_KEY), "gateway key")
    for line in (text or "").splitlines():
        found = line.strip()
        found = found[len(KEY_LINE):] if found.startswith(KEY_LINE) else found
        if found.startswith("egw_") and " " not in found:
            return found, None
    return None, problem or ("the gateway key %s holds no key; connect this computer again" % GATEWAY_KEY
                             if text else None)


def gateway():
    """((address, key), problem); (None, None) on a computer that has the door alone."""
    text, problem = _private_read(_own(CONNECTION), "gateway connection")
    if problem or not text:
        return None, problem
    try:
        origin = json.loads(text)["origin"]
        usable = _usable(origin)
    except (ValueError, KeyError, TypeError, AttributeError):
        usable = False
    if not usable:
        return None, "the gateway connection %s names no https address" % CONNECTION
    key, problem = gateway_key()
    return (origin.rstrip("/") + "/v1/mcp", key) if key else None, problem


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # the token goes to the door and nowhere it points
        return None


class _Through(urllib.request.BaseHandler):
    """Every https request by CONNECT through this one proxy; the far end's certificate is checked
    inside the tunnel. urllib's own ProxyHandler would let the environment's no_proxy go round it."""
    handler_order = 100  # before the handler that connects

    def __init__(self, via: dict):
        self._via = via

    def https_open(self, req):
        if urllib.parse.urlsplit(req.full_url).hostname not in LOOPBACK:
            host = "[%s]" % self._via["host"] if ":" in self._via["host"] else self._via["host"]
            req.set_proxy("%s:%d" % (host, self._via["port"]), "http")
            if self._via["auth"]:
                req.add_unredirected_header("Proxy-authorization", self._via["auth"])
        return None  # the next handler connects


def _opener(via=None, tls=None):
    """With `via` (hook.conf's proxy), that one alone: the environment's are taken out, as they are for
    {}, no proxy at all (_way). None is Python's own way. RAISES OSError when the hook's file cannot be read."""
    handlers = [_NoRedirect, urllib.request.HTTPSHandler(context=tls or _hook()._tls_context())]
    if via is not None:
        handlers += [urllib.request.ProxyHandler({})] + ([_Through(via)] if via else [])
    return urllib.request.build_opener(*handlers)


def _with_certificate(via=None):
    """An opener that shows this computer's certificate. RAISES OSError when it cannot be used."""
    context = _hook()._tls_context()
    context.load_cert_chain(*map(_own, CERTIFICATE))
    return _opener(via, context)


def _error(msg_id, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32000, "message": "Elvar: " + text}}


def _ids(message):
    """The ids of the requests in a message (a notification or a response has none)."""
    items = message if isinstance(message, list) else [message]
    return [m.get("id") for m in items
            if isinstance(m, dict) and "method" in m and m.get("id") is not None]


def _answers(raw: bytes, ctype: str):
    """The JSON-RPC messages in the door's answer: a JSON body, or an event stream's data."""
    text = raw.decode("utf-8")
    if "text/event-stream" in ctype:
        out, data = [], []
        for line in text.splitlines() + [""]:
            if line.startswith("data:"):
                data.append(line[5:].lstrip())
            elif not line and data:
                out.append(json.loads("\n".join(data)))
                data = []
        return out
    return [json.loads(text)] if text.strip() else []


class Bridge:
    """One session: with the door, or, given an `opener` with the certificate, with the gateway."""

    def __init__(self, url: str, secret: str, opener=None, via=None):
        self.url = url
        self._secret = secret
        self._opener = opener or _opener(via)
        self._via = via  # a new key goes the same way
        self._run = "mcp-" + os.urandom(12).hex() if opener else None
        self._name = "gateway" if opener else "server"
        self.session = None
        self.agent = "elvar-mcp-bridge/%s (%s; python %s)" % (
            VERSION, platform.system() or "unknown", platform.python_version())

    def send(self, message):
        """The answers. The key is replaced while a session is open: one that is refused is read again, once."""
        refused, answers = self._send(message)
        if refused and self._run:
            key, _ = gateway_key()
            if key and key != self._secret:
                try:
                    self._opener = _with_certificate(self._via)
                except OSError:  # being written, or gone: the answer stands, and the next call reads it again
                    return answers
                self._secret = key
                _, answers = self._send(message)
        return answers

    def _send(self, message):
        """(whether the key was refused, the answers)."""
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream",
                   "Authorization": "Bearer " + self._secret,
                   "User-Agent": self.agent}
        if self._run:
            headers["X-Elvar-Run"] = self._run
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        req = urllib.request.Request(self.url, data=json.dumps(message).encode("utf-8"),
                                     method="POST", headers=headers)
        try:
            with self._opener.open(req, timeout=TIMEOUT_S) as resp:
                status, ctype = resp.status, resp.headers.get("Content-Type", "")
                sid = resp.headers.get("Mcp-Session-Id")
                raw = resp.read(MAX_ANSWER)
        except urllib.error.HTTPError as e:
            status, ctype, sid = e.code, e.headers.get("Content-Type", ""), None
            raw = e.read(65536)
        except (urllib.error.URLError, OSError) as e:
            return False, [_error(i, "the %s did not answer (%s)" % (self._name, getattr(e, "reason", e)))
                           for i in _ids(message)]
        except ValueError:  # its text can quote a header, and so the key
            return False, [_error(i, "the request to the %s could not be sent" % self._name)
                           for i in _ids(message)]
        if sid:
            self.session = sid
        if 200 <= status < 300:
            try:
                return False, _answers(raw, ctype)
            except ValueError:
                return False, [_error(i, "the %s's answer could not be read" % self._name) for i in _ids(message)]
        why = {401: "the gateway refused this computer's key (ended, retired or revoked); connect "
                    "this computer again" if self._run else
                    "the server refused this machine's token (retired or revoked); run: "
                    "elvar connect --replace",
               403: "the %s refused this call for this machine's scope" % self._name}.get(
            status, "the %s answered HTTP %d" % (self._name, status))
        return status == 401, [_error(i, why) for i in _ids(message)]


def _write(obj) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _bridge():
    """(this computer's bridge, problem)."""
    try:
        found, problem = gateway()
    except OSError as e:
        return None, str(e)
    if found:
        try:
            via, trouble = proxy()
            if trouble:  # the gateway's address is not hook.conf's to give: said, and tried without
                _log(trouble)
            way = _way(via, found[0])
            return Bridge(*found, opener=_with_certificate(way), via=way), None
        except (OSError, ValueError) as e:
            return None, "this computer's certificate could not be used (%s)" % e
    if problem:
        return None, problem
    url, problem = door_url()
    via, problem = (None, problem) if problem else proxy()
    secret, problem = (None, problem) if problem else token()
    try:
        return (Bridge(url, secret, via=_way(via)), None) if secret else (None, problem)
    except OSError as e:
        return None, "the server's certificate cannot be checked: %s" % e


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] in (["--version"], ["-V"]):
        print("elvar-mcp-bridge %s" % VERSION)
        return 0
    if argv[:1] == ["--key"]:
        key, problem = gateway_key()
        if key:
            print(key)
        else:
            _log(problem or "this computer has no gateway key")
        return 0 if key else 1
    bridge, problem = _bridge()
    if problem:
        _log(problem)
    for line in sys.stdin.buffer:
        if len(line) > MAX_LINE:
            _log("a message over %d bytes was dropped" % MAX_LINE)
            continue
        if not line.strip():
            continue
        try:
            message = json.loads(line.decode("utf-8"))
        except ValueError:
            _write({"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "parse error"}})
            continue
        if bridge is None:
            for i in _ids(message):
                _write(_error(i, problem))
            continue
        for answer in bridge.send(message):
            _write(answer)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
