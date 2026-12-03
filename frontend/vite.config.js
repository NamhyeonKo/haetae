import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// /api 요청은 C 백엔드(./haetae --serve, 127.0.0.1:8787)로 전달
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': 'http://127.0.0.1:8787' } },
})
