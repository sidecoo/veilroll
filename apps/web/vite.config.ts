import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@repo-root": path.resolve(__dirname, "../.."),
      "@veilroll/core": path.resolve(__dirname, "../../packages/core"),
    },
  },
  server: {
    fs: {
      allow: [path.resolve(__dirname, "../..")],
    },
  },
  build: {
    target: "es2022",
    sourcemap: false,
    outDir: "dist",
    rollupOptions: {
      output: {
        manualChunks(id: string) {
          if (id.includes("node_modules/react") || id.includes("node_modules/react-dom") || id.includes("node_modules/scheduler")) {
            return "vendor-react";
          }
          if (id.includes("node_modules/ethers") || id.includes("node_modules/@noble") || id.includes("node_modules/aes-js")) {
            return "vendor-ethers";
          }
          if (id.includes("node_modules/poseidon-lite") || id.includes("node_modules/@zk-kit")) {
            return "vendor-poseidon";
          }
          return undefined;
        },
      },
    },
  },
});
