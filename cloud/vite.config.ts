import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The dev server proxies the management API so the app is same-origin in
// development exactly as it is when agentgate-cloud serves the built files.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: process.env.AGENTGATE_CLOUD_API ?? "http://127.0.0.1:8090", changeOrigin: false },
    },
  },
  build: { outDir: "dist", sourcemap: true },
  test: { include: ["src/**/*.test.ts"], environment: "node" },
});
