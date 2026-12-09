import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The browser only talks to its own origin. In development the dev server
// (port 5173) forwards /bff to the Go backend; in production the backend
// serves the built files itself, so there is no proxy and no CORS.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/bff": "http://127.0.0.1:3004",
    },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
  },
});
