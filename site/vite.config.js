import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The site shows the version from the main crate, so it never needs a manual bump.
const cargo = readFileSync(new URL('../Cargo.toml', import.meta.url), 'utf8')
const version = cargo.match(/^version\s*=\s*"([^"]+)"/m)?.[1] ?? ''

// Served from https://chriscasella.github.io/radlock/
export default defineConfig({
  base: '/radlock/',
  plugins: [react()],
  define: { __RADLOCK_VERSION__: JSON.stringify(version) },
  // Images are imported straight from the repository's assets/ folder.
  server: { fs: { allow: ['..'] } },
})
