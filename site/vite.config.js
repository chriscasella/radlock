import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Served from https://chriscasella.github.io/radlock/
export default defineConfig({
  base: '/radlock/',
  plugins: [react()],
  // Images are imported straight from the repository's assets/ folder.
  server: { fs: { allow: ['..'] } },
})
