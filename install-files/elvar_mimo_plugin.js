// elvar_mimo_plugin.js: Elvar's governance for MiMo Code (and the opencode plugin API it shares).
//
// PRODUCT CODE. `elvar wire` names this file in MiMo Code's user config (`plugin`, as
// ["file://<this file>", {"python": "<interpreter>"}], or {"program": "<elvar-hook>"} from the desktop
// app, which starts the same adapter); it decides nothing itself. Each tool call
// is handed, before it runs, to elvar_harness.py beside it (`mimo-code pre`), which asks the one
// decision core, elvar_agent_hook.py, exactly as Claude Code's hook does.
//
// THE HOOKS, AND THE CORE'S EVENT EACH ONE IS (measured on MiMo Code 0.1.17, 27 Nov 2026):
//   chat.message          prompt         a person's prompt, before any model call. A throw here
//                                        ends the turn: no model request, no tool (measured). So a
//                                        stop that reached the session while it sat idle refuses
//                                        the next prompt, as Claude Code's UserPromptSubmit does.
//   tool.execute.before   pre            every tool call, before it runs.
//   tool.execute.after    post           a call that ran and returned (a Bash that exits 1 too).
//                                        `input.args` carries the call's arguments (measured).
//   event metrics.tool_call, status error
//                         post-failure   a call that threw (a read of a missing file). MiMo Code
//                                        fires no tool.execute.after for it, nor for a call this
//                                        plugin refused (measured); the arguments are the ones
//                                        tool.execute.before saw, kept here by call id. A call this
//                                        plugin refused sends none: it never ran, its `pre` row
//                                        says so, and a hold of it stays for an admin.
//   chat.params           (none)         the model the session's next turn runs on.
// MiMo Code sends no session start or end a plugin can rely on in `mimo run`: the prompt opens
// the door's session (the core's open, as at a session start), and nothing closes it.
//
// WHY THROW, NEVER `output.cancel`. MiMo Code 0.1.17 runs a config plugin's tool.execute.before
// with no time limit and lets its error end the call (read in its Plugin.trigger; measured: the
// call is reported failed with this error and never runs). A plugin file it finds on disk runs
// after this one, on the same `output`: a cancel set here could be set back there, and a file
// plugin's own error is rolled back and let through. A throw ends the chain here, so nothing that
// runs later can undo a refusal.
//
// FAILS CLOSED, as the core fails closed on Claude Code: a call is refused whenever the adapter
// cannot start, exits non-zero, prints no answer this file can read, or has not answered within
// LIMIT_MS (above the core's own 20 s ceiling for a whole `pre`). A prompt is refused only when
// the core says so (a stop): a prompt is no act, and every call it leads to is still asked.
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ADAPTER = join(HERE, "elvar_harness.py");
const LIMIT_MS = 60000;
const OUT_MAX = 1024 * 1024;
// The calls whose arguments are kept for a post-failure, by call id. Bounded: past it the oldest
// goes, and its failure, if one comes, is recorded without the arguments' hash.
const KEPT_MAX = 256;

function adapter(start, event, body, cwd) {
  return new Promise((resolve, reject) => {
    let out = "";
    let err = "";
    let done = false;
    const child = spawn(start[0], [...start.slice(1), "mimo-code", event], {
      cwd: cwd || HERE,
      stdio: ["pipe", "pipe", "pipe"],
      // macOS: these two get past -I (an undefined value is left out of the child's environment).
      env: { ...process.env, PYTHONEXECUTABLE: undefined, __PYVENV_LAUNCHER__: undefined },
    });
    const finish = (fn, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      fn(value);
    };
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(reject, new Error("no answer within " + LIMIT_MS / 1000 + " s"));
    }, LIMIT_MS);
    child.on("error", (e) => finish(reject, e));
    child.stdout.on("data", (d) => {
      if (out.length < OUT_MAX) out += d;
    });
    child.stderr.on("data", (d) => {
      if (err.length < OUT_MAX) err += d;
    });
    child.on("close", (code) => finish(resolve, { code, out, err }));
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(body));
  });
}

function said(r) {
  if (r.code !== 0) return null;
  try {
    return JSON.parse(r.out.trim().split("\n").pop());
  } catch (e) {
    return null;
  }
}

export const ElvarGovernance = async (ctx, options = {}) => {
  const given = (name) => (typeof options[name] === "string" && options[name]) || null;
  const start = given("program") ? [given("program")] : [given("python") || "python3", "-I", ADAPTER];
  const directory = ctx && typeof ctx.directory === "string" ? ctx.directory : undefined;
  const models = new Map();
  const kept = new Map(); // callID -> {tool, sessionID, args}: for a post-failure
  const refused = new Map(); // callIDs this plugin refused: no post-failure for them
  const body = (input, args) => ({
    input: { tool: input.tool, sessionID: input.sessionID, callID: input.callID },
    args: args && typeof args === "object" ? args : {},
    directory,
    model: models.get(input.sessionID) ?? null,
  });
  const keep = (map, key, value) => {
    map.delete(key);
    if (map.size >= KEPT_MAX) map.delete(map.keys().next().value);
    map.set(key, value);
  };
  const remember = (sessionID, m) => {
    if (!m || !sessionID) return;
    const provider = m.providerID;
    const id = m.id ?? m.modelID ?? "";
    const name = provider ? provider + "/" + id : String(id);
    if (name) models.set(sessionID, name.slice(0, 120));
  };
  return {
    // A person's prompt: the core opens the door's session (refreshing its policy) and refuses
    // the prompt only when the stop reached it. Anything else lets the prompt through.
    "chat.message": async (input) => {
      if (!input || typeof input.sessionID !== "string") return;
      remember(input.sessionID, input.model);
      let r;
      try {
        r = await adapter(start, "prompt", body({ tool: null, sessionID: input.sessionID,
                                                    callID: null }, {}), directory);
      } catch (e) {
        return;
      }
      const s = said(r);
      if (s && s.decision === "deny") {
        throw new Error((typeof s.reason === "string" && s.reason) || "Elvar: stopped");
      }
    },
    // The model the session's next turn runs on: tool.execute.before does not name it.
    "chat.params": async (input) => {
      if (input) remember(input.sessionID, input.model);
    },
    "tool.execute.before": async (input, output) => {
      const args = output && output.args;
      if (input && input.callID) {
        keep(kept, input.callID, { tool: input.tool, sessionID: input.sessionID, args });
      }
      const refuse = (message) => {
        if (input && input.callID) keep(refused, input.callID, true);
        throw new Error(message);
      };
      let r;
      try {
        r = await adapter(start, "pre", body(input, args), directory);
      } catch (e) {
        refuse("Elvar: the governance hook could not run (" + (e && e.message) +
          "); a call it cannot check is refused");
      }
      if (r.code !== 0) {
        const err = r.err.trim().slice(0, 2000);
        refuse(err.startsWith("Elvar") ? err : "Elvar: the governance hook failed (" +
          (err || "exit " + r.code) + "); this call is refused");
      }
      const s = said(r);
      if (!s) refuse("Elvar: the governance hook's answer could not be read; this call is refused");
      if (s.decision === "allow") return;
      refuse((typeof s.reason === "string" && s.reason) || "Elvar: refused");
    },
    // The call ran: recorded with its outcome, as Claude Code's PostToolUse is. Never awaited, so
    // a slow door never holds the session; a row the door does not take waits in the late spool.
    "tool.execute.after": async (input) => {
      if (!input) return;
      const was = kept.get(input.callID);
      kept.delete(input.callID);
      const args = input.args && typeof input.args === "object" ? input.args : was && was.args;
      adapter(start, "post", body(input, args), directory).catch(() => {});
    },
    // A call that threw: MiMo Code says so only on its bus (metrics.tool_call, status error).
    event: async (input) => {
      const ev = input && input.event;
      if (!ev || ev.type !== "metrics.tool_call") return;
      const p = ev.properties || {};
      if (p.tool_call_status !== "error" || typeof p.tool_call_id !== "string") return;
      const id = p.tool_call_id;
      const was = kept.get(id);
      kept.delete(id);
      if (refused.has(id)) {
        refused.delete(id);
        return;
      }
      const call = { tool: (was && was.tool) || p.tool_name, sessionID: (was && was.sessionID) ||
                     p.sessionID, callID: id };
      adapter(start, "post-failure", body(call, was && was.args), directory).catch(() => {});
    },
  };
};
