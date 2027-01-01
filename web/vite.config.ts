import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

export default defineConfig({
  plugins: [preact()],
  build: {
    outDir: "../internal/api/web/dist",
    emptyOutDir: true,
    sourcemap: false,
    assetsDir: "assets",
  },
});
