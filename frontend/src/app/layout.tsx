import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({ subsets: ["latin"], variable: "--font-sans" });
const mono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-mono" });

export const metadata: Metadata = {
  title: "FLOWSINT | Threat Intelligence Platform",
  description: "Advanced MVP Threat Intel Visualization",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body
        className={`${inter.variable} ${mono.variable} antialiased bg-slate-950 text-slate-100 h-screen w-screen overflow-hidden`}
      >
        {children}
      </body>
    </html>
  );
}
