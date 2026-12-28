import { defineConfig } from 'vite';
import path from 'path';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-ibe-gate/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'ibe-gate-python-kit.zip', prefix: 'ibe-gate-python-kit' }),
  ],
  resolve: {
    alias: {
      '@noble/curves/bls12-381.js': path.resolve(
        __dirname,
        'node_modules/@noble/curves/bls12-381.js'
      ),
      '@noble/hashes/sha2.js': path.resolve(
        __dirname,
        'node_modules/@noble/hashes/sha2.js'
      ),
    },
  },
});
