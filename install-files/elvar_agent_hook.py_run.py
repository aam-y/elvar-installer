#!/usr/bin/env python3
"""elvar_agent_hook.py_run: what the agent tool runs. It loads elvar_agent_hook.py from beside itself and
runs its main.

Python compiles a file it is given to run at every start, and keeps the compiled form only of a file
it loads. So this one stays a few lines, and the hook beside it is compiled once: again only when the
file changes. Nothing is decided here. A hook that cannot be loaded or run refuses the call (exit 2),
on a tool call and on a prompt; the other events exit 0.
"""
import importlib.util
import os
import sys


def main(argv):
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "elvar_agent_hook.py")
    try:
        spec = importlib.util.spec_from_file_location("elvar_agent_hook", path)
        hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hook)
        return hook.main([path] + argv[1:])
    except BaseException as exc:  # noqa: BLE001 - a traceback exits 1, which lets a tool call through
        event = argv[1] if len(argv) > 1 else ""
        refused = event in ("pre", "prompt", "check", "needless")
        try:
            sys.stderr.write("Elvar agent hook: %s: %s\n" % ("refused" if refused else "error", type(exc).__name__))
        except BaseException:  # noqa: BLE001, S110 - the answer is the exit code, said or not
            pass
        return 2 if refused else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
