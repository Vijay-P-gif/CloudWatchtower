import tailwindcss from "@tailwindcss/vite";
export default {
  plugins: [tailwindcss()],
  server: {
    host: "127.0.0.1",
    strictPort: true,
    proxy: {
      "/api": { target: process.env.API_URL || "http://127.0.0.1:8000" },
    },
  },
};
