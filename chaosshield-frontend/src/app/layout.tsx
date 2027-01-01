import type { Metadata } from "next";
import { Plus_Jakarta_Sans, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const jakarta = Plus_Jakarta_Sans({
  subsets: ["latin"],
  variable: "--font-jakarta",
  weight: ["400", "500", "600", "700", "800"],
});

const jetbrains = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  weight: ["400", "500", "600"],
});

export const metadata: Metadata = {
  title: "ChaosShield — Bright Vector Defense Lab",
  description:
    "Interactive AI & vector-similarity defense lab built with Spring Boot 4.1, Apache Kafka, Redis Stack HNSW, and Ollama.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body
        className={`${jakarta.variable} ${jetbrains.variable} font-[family-name:var(--font-jakarta)] antialiased selection:bg-sky-200 selection:text-sky-950`}
      >
        {children}
      </body>
    </html>
  );
}
