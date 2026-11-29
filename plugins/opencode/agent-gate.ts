import { execSync } from "node:child_process";

export const AgentGatePlugin = async ({ directory }: { directory: string }) => {
  const runGate = (quiet: boolean) => {
    const flag = quiet ? " --quiet" : "";
    execSync(`agent-gate check${flag} --verify gpg .`, {
      cwd: directory,
      stdio: "inherit",
    });
  };

  return {
    "session.created": async () => {
      runGate(false);
    },
    "tool.execute.before": async () => {
      runGate(true);
    },
  };
};
