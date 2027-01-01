import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        panel: "rgba(13, 20, 35, 0.78)",
      },
    },
  },
  plugins: [],
};

export default config;
