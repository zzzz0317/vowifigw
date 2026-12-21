import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
  },
  server: {
    proxy: {
      '/api': {
        target: process.env.VOWIFIGW_DEV_API || 'https://localhost:8443',
        secure: false,
      },
      '/ws': {
        target: process.env.VOWIFIGW_DEV_API || 'wss://localhost:8443',
        ws: true,
        secure: false,
      },
    },
  },
});
