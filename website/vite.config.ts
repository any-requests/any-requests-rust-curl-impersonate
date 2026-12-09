import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `base` is the repository path, because the site is published from GitHub
// Pages at https://<owner>.github.io/<repo>/. A custom domain would need this
// changed, nothing else. The repo is any-requests-rust-curl-impersonate, and
// Pages mounts it under that exact path: an earlier value, /rust-curl-impersonate/,
// made every asset URL 404 and the page render as a blank body.
export default defineConfig({
  base: "/any-requests-rust-curl-impersonate/",
  plugins: [react()],
  build: {
    outDir: "dist",
    sourcemap: false,
  },
});
