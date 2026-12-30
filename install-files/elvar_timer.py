#!/usr/bin/env python3
"""elvar_timer: whether Elvar keeps itself up to date here, and the account's timer that does it.

`elvar updates on|ask|off` is the person's choice, kept in ~/.elvar/update.json. While the script is wired into a tool and
there is a root key to hold an update to, the account has a timer (a systemd user timer, a launch agent or a scheduled
task; none asks for an administrator) that runs `elvar_update.py auto` every six hours. elvar_update.py, which checks and
puts in what is signed, is handed to what needs it as `u`. Stdlib only, Python 3.9 or later.
"""
from __future__ import annotations

import contextlib
import getpass
import importlib.util
import os
import plistlib
import re
import socket
import subprocess
import sys
import time
import zlib
from xml.sax.saxutils import escape

WINDOWS = os.name == "nt"
# `elvar updates`: the first is what holds until a person says otherwise
SETTINGS = ("on", "ask", "off")
UNIT, AGENT, TASK = "elvar-update", "uk.co.elvarsystems.update", "Elvar update"
# a last look older than this is said by `elvar status`: the timer runs every six hours
STALE_S = 3 * 24 * 60 * 60


def _beside(name):
    """A module from this file's own folder, by path: `-I` leaves that folder off sys.path."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _home(*parts):
    return os.path.join(os.path.expanduser("~"), ".elvar", *parts)


def setting(kept):
    said = kept.get("auto")
    return said if said in SETTINGS else SETTINGS[0]


def line(kept):
    """`elvar status`'s line, and `elvar updates`'s."""
    said = {"on": "by themselves (to change: elvar updates ask, or off)",
            "ask": "you are told, and run elvar update (to change: elvar updates on, or off)",
            "off": "off (to change: elvar updates on, or ask)"}[setting(kept)]
    looked = kept.get("looked")
    if setting(kept) != "off" and isinstance(looked, int) and time.time() - looked > STALE_S:
        said += ". Not checked since %s: run elvar wire" % time.strftime("%d %b %Y", time.localtime(looked))
    return "Updates    " + said


def updates(u, value):
    """`elvar updates`: say the choice, or keep a new one."""
    if value:
        os.makedirs(_home(), u.FOLDER, exist_ok=True)
        u.keep(auto=value)
    print("  " + line(u.kept()))
    if not u.trust()[1]:
        print("  Updates are not on yet. To bring Elvar up to date, run the install line again:\n    " + u.INSTALL)
    elif value:
        sync(u=u)
    return 0


def _account_home():
    """The home the system gives this account, whatever the environment says."""
    if not WINDOWS:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir
    import ctypes
    from ctypes import wintypes
    token, size, said = wintypes.HANDLE(), wintypes.DWORD(1024), ctypes.create_unicode_buffer(1024)
    kernel, advapi, userenv = ctypes.windll.kernel32, ctypes.windll.advapi32, ctypes.windll.userenv
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    userenv.GetUserProfileDirectoryW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        return ""
    try:
        return said.value if userenv.GetUserProfileDirectoryW(token, said, ctypes.byref(size)) else ""
    finally:
        kernel.CloseHandle(token)


def _own_account():
    """Whether HOME is the account's own. The system's timers belong to the account, so a run with another HOME (a
    test, a trial folder) must leave them alone."""
    try:
        return os.path.samefile(os.path.expanduser("~"), _account_home())
    except (OSError, KeyError):
        return False


def _ran(*argv):
    """What the program said, or None when it failed."""
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", check=False,
                              timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _ok(*argv):
    return _ran(*argv) is not None


def _changed(path, data):
    """`data` at `path`; whether it was not there already."""
    try:
        with open(path, "rb") as f:
            if f.read() == data:
                return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    _beside("elvar_update")._write(path + ".tmp.%d" % os.getpid(), data, path, 0o644)
    return True


def _program():
    """The Python the timer starts, outside any virtual environment; on Windows the one that opens no window."""
    python = getattr(sys, "_base_executable", None) or sys.executable
    quiet = os.path.join(os.path.dirname(python), "pythonw.exe")
    return quiet if WINDOWS and os.path.isfile(quiet) else python


def _minute():
    """A minute of the hour that is this computer's own, so that not all ask at once."""
    return zlib.crc32(("%s %s" % (socket.gethostname(), _home())).encode()) % 60


def _systemd(wanted, run):
    folder = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user")
    service, timer = (os.path.join(folder, UNIT + end) for end in (".service", ".timer"))
    if not wanted:
        if os.path.lexists(timer):
            _ok("systemctl", "--user", "disable", "--now", UNIT + ".timer")
            for path in (timer, service):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
            _ok("systemctl", "--user", "daemon-reload")
        return True
    started = " ".join('"%s"' % a.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") for a in run)
    _changed(service, ("[Unit]\nDescription=Keep Elvar up to date\n\n[Service]\nType=oneshot\nExecStart=%s\n" % started).encode())
    _changed(timer, ("[Unit]\nDescription=Keep Elvar up to date\n\n[Timer]\nOnCalendar=*-*-* 00/6:%02d:00\nPersistent=true\n"
                     "RandomizedDelaySec=1h\n\n[Install]\nWantedBy=timers.target\n" % _minute()).encode())
    return _ok("systemctl", "--user", "daemon-reload") and _ok("systemctl", "--user", "enable", "--now", UNIT + ".timer")


def _launchd(wanted, run):
    path = os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents", AGENT + ".plist")
    domain = "gui/%d" % os.getuid()
    job = "%s/%s" % (domain, AGENT)
    if not wanted:
        if os.path.lexists(path):
            _ok("launchctl", "bootout", job)
            os.unlink(path)
        return True
    changed = _changed(path, plistlib.dumps({"Label": AGENT, "ProgramArguments": run, "StartCalendarInterval": [
        {"Hour": hour, "Minute": _minute()} for hour in (3, 9, 15, 21)]}))
    loaded = _ran("launchctl", "print", job)
    if loaded is not None:
        # unloading it while it runs would end the very update that is writing it: the new file is read at the next login
        if not changed or "state = running" in loaded:
            return True
        _ok("launchctl", "bootout", job)
    return _ok("launchctl", "bootstrap", domain, path)


def _schtasks(wanted, run):
    user = getpass.getuser()
    name, path = "%s (%s)" % (TASK, user), _home("update-task.xml")
    if not wanted:
        if os.path.lexists(path):
            _ok("schtasks", "/Delete", "/TN", name, "/F")
            os.unlink(path)
        return True
    sid = re.search(r"S-1-[0-9-]+", _ran("whoami", "/user", "/fo", "csv", "/nh") or "")
    who = escape(sid.group() if sid else user)
    _changed(path, ("""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Keep Elvar up to date</Description></RegistrationInfo>
  <Triggers><CalendarTrigger>
    <Repetition><Interval>PT6H</Interval><Duration>P1D</Duration></Repetition>
    <StartBoundary>2027-01-01T00:%02d:00</StartBoundary>
    <RandomDelay>PT1H</RandomDelay>
    <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
  </CalendarTrigger></Triggers>
  <Principals><Principal><UserId>%s</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
  </Settings>
  <Actions><Exec><Command>%s</Command><Arguments>%s</Arguments></Exec></Actions>
</Task>
""" % (_minute(), who, escape(run[0]), escape(subprocess.list2cmdline(run[1:])))).encode("utf-16"))
    return _ok("schtasks", "/Create", "/TN", name, "/XML", path, "/F")


def sync(wanted=None, u=None):
    """The timer as this computer should have it: there while the script is wired into a tool and there is a root key to
    hold an update to, gone otherwise. Says so when the system would not take it; never fails the command it is part of."""
    if not _own_account():
        return
    u = u or _beside("elvar_update")
    try:
        if wanted is None:
            wanted = bool(_beside("elvar_wire").named()[0] and u.trust()[1])
        how = _schtasks if WINDOWS else _launchd if sys.platform == "darwin" else _systemd
        done = how(wanted, [_program(), "-I", _home("lib", "elvar", "elvar_update.py"), "auto"])
        if not wanted:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(_home("update.log"))
    except (u.Refused, OSError, ValueError) as e:
        done = False
        print("  Note       %s" % e)
    if not done:
        print("  Note       this computer took no timer, so Elvar does not update here by itself. To update: elvar update")
    elif wanted:
        print("  " + line(u.kept()))


def auto(u, shell):
    """What the timer runs. Its words go to ~/.elvar/update.log: there is no window to say them in."""
    how = setting(u.kept())
    if how == "off":
        return 0
    log = os.open(_home("update.log"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    sys.stdout = sys.stderr = open(log, "w", encoding="utf-8", errors="replace", buffering=1)
    u.UNATTENDED = True
    print(time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime()))
    try:
        code = u.update(how == "ask", shell)
    except BaseException:
        # since when, so that the next session can say it once it has gone on for days
        if not u.kept().get("failing"):
            u.keep(failing=int(time.time()))
        raise
    return 0 if code == 3 else code
