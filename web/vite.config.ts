import { execSync } from "node:child_process";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// shortcut: sha resolved at config load, rebuild to pick up a new commit
function gitSha(): string {
  try {
    return execSync("git rev-parse --short HEAD").toString().trim();
  } catch {
    return "dev";
  }
}

export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist" },
  // empty unless BUILD_ENV is set at build time (see staging/Dockerfile) — local/prod ship no strip
  define: { __BUILD_COMMIT__: JSON.stringify(gitSha()), __BUILD_ENV__: JSON.stringify(process.env.BUILD_ENV ?? "") },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test/setup.ts",
  },
});
