import { defineConfig } from "vite";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const version = readFileSync(resolve(fileURLToPath(new URL(".", import.meta.url)), "../VERSION"), "utf-8").trim();

export default defineConfig({
  worker: {
    format: "es",
  },
  define: {
    "import.meta.env.VITE_EVENTLENS_VERSION": JSON.stringify(version),
  },
});
