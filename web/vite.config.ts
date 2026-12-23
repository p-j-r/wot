import { defineConfig } from "vite";

export default defineConfig({
  base: "/",
  publicDir: "public",
  build: {
    outDir: "dist",
    assetsDir: "_static",
    sourcemap: false,
    emptyOutDir: true,
    target: "es2022",
  },
});
