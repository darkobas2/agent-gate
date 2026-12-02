import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

function execAgentGate(args: string[], cwd: string) {
  let res = spawnSync("agent-gate", args, { cwd, encoding: "utf8" });
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT" && process.env.HOME) {
    const fallback = join(process.env.HOME, ".cargo", "bin", "agent-gate");
    if (existsSync(fallback)) {
      res = spawnSync(fallback, args, { cwd, encoding: "utf8" });
    }
  }
  return res;
}

function resolveCwd(ctx: any): string {
  const loc = ctx?.location;
  if (typeof loc === "string" && loc.length > 0) return loc;
  if (loc && typeof loc === "object") {
    for (const key of ["directory", "path", "root", "cwd", "worktree"]) {
      if (typeof loc[key] === "string" && loc[key].length > 0) return loc[key];
    }
  }
  if (typeof ctx?.directory === "string" && ctx.directory.length > 0) return ctx.directory;
  return process.cwd();
}

export default {
  id: "agent-gate",
  setup(ctx: any) {
    const directory = resolveCwd(ctx);

    const runGate = (quiet: boolean) => {
      const args = ["check"];
      if (quiet) args.push("--quiet");
      args.push("--verify", "gpg", ".");
      const res = execAgentGate(args, directory);
      if (res.error) {
        throw new Error(`agent-gate failed to run: ${res.error.message}`);
      }
      if (res.status !== 0) {
        const msg = (res.stderr || res.stdout || "").trim();
        throw new Error(msg || `Blocked by agent-gate (exit ${res.status})`);
      }
    };

    ctx.tool.hook("execute.before", () => {
      runGate(true);
    });
  },
};
