import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  // Set KEYRIDIAN_PUBLIC_URL=http://localhost:5173 on the server while developing.
  server: { port: 5173, strictPort: true, proxy: { '/api': { target: 'http://127.0.0.1:8080', ws: true } } },
});
