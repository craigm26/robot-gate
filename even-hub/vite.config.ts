import { defineConfig } from "vite";
import { glanceCard } from "./scripts/glance-card-module.mjs";

export default defineConfig({
  base: "./",
  plugins: [glanceCard()],
  build: {
    outDir: "dist",
    assetsDir: "assets",
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    host: "0.0.0.0",
    port: 5173,
    strictPort: true,
    // The shared status rules live next to this folder, in the same repository.
    fs: { allow: [".", "../ui", "../scripts"] },
  },
});
