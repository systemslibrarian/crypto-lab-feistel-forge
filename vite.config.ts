import { defineConfig, configDefaults } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// base must match the GitHub Pages project subpath:
// https://systemslibrarian.github.io/crypto-lab-feistel-forge/
export default defineConfig({
  base: '/crypto-lab-feistel-forge/',
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'feistel-forge-python-kit.zip',
      prefix: 'feistel-forge-python-kit',
    }),
  ],
  worker: { format: 'es' },
  build: {
    target: 'es2022',
    sourcemap: true,
  },
  test: {
    // Colocated unit tests only; keep the Playwright specs in e2e/ out of the
    // Vitest run so they are not collected as unit tests.
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
});
