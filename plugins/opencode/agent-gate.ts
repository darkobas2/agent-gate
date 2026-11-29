import { execSync } from "node:child_process";

export const AgentGatePlugin = async ({ directory }: { directory: string }) => {
  const runGate = () => {
    execSync("agent-gate check --verify gpg .", {
      cwd: directory,
      stdio: "inherit",
    });
  };

  return {
    "session.created": async () => {
      runGate();
    },
  };
};
