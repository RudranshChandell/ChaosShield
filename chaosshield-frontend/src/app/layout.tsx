import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ChaosShield — Real-Time Threat Evaluation & Vector Defense Console",
  description:
    "Interactive threat defense console for ChaosShield Engine (Spring Boot 4.1, Apache Kafka, Redis Stack HNSW Vector Search, and Ollama).",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased selection:bg-emerald-500/30 selection:text-emerald-100">
        {children}
      </body>
    </html>
  );
}
