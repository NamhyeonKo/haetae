import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// /api requests go to the C backend (./haetae --serve, 127.0.0.1:8787)
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': 'http://127.0.0.1:8787' } },
})
