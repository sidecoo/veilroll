import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import path from "node:path";

export default defineConfig({
  plugins: [
    react(),
    nodePolyfills({
      include: ["buffer", "process", "stream", "util", "events", "crypto", "path"],
      globals: {
        Buffer: true,
        global: true,
        process: true,
      },
    }),
  ],
  resolve: {
    alias: {
      "@repo-root": path.resolve(__dirname, "../.."),
      "@veilroll/core": path.resolve(__dirname, "../../packages/core"),
      ethers: path.resolve(__dirname, "node_modules/ethers"),
      "poseidon-lite": path.resolve(__dirname, "node_modules/poseidon-lite"),
      "vite-plugin-node-polyfills/shims/buffer": path.resolve(
        __dirname,
        "node_modules/vite-plugin-node-polyfills/shims/buffer/dist/index.js",
      ),
      "vite-plugin-node-polyfills/shims/global": path.resolve(
        __dirname,
        "node_modules/vite-plugin-node-polyfills/shims/global/dist/index.js",
      ),
      "vite-plugin-node-polyfills/shims/process": path.resolve(
        __dirname,
        "node_modules/vite-plugin-node-polyfills/shims/process/dist/index.js",
      ),
    },
    dedupe: ["ethers", "poseidon-lite"],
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
      input: {
        main: path.resolve(__dirname, "index.html"),
        pay: path.resolve(__dirname, "pay/index.html"),
        offline: path.resolve(__dirname, "offline.html"),
      },
      output: {
        manualChunks(id: string) {
          if (id.includes("preload-helper") || id.includes("commonjsHelpers")) {
            return "vendor-runtime";
          }
          if (id.includes("node_modules/@hinkal/common")) {
            return "vendor-hinkal-live";
          }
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
