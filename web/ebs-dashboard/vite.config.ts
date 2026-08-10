/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'jsdom',
    // Required for @testing-library/react's automatic afterEach cleanup —
    // without it, rendered DOM leaks across tests.
    globals: true,
  },
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    outDir: '../static',
    emptyOutDir: true,
    target: 'es2020',
    chunkSizeWarningLimit: 700,
    // EBS-129: never emit source maps to the served tree — they expose the
    // full TypeScript source, comments, and internal structure of the admin UI.
    sourcemap: false,
  },
  server: {
    port: 5174,
    host: '127.0.0.1',
    proxy: {
      '/api': {
        target: 'http://localhost:8007',
        changeOrigin: true,
      },
    },
  },
})
