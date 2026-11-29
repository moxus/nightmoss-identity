import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

export default defineConfig({
  base: "./",
  build: { outDir: "../server/dist/web", emptyOutDir: true },
  plugins: [svelte()],
});
