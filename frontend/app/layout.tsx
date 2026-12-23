import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PakIntel-CTI | Enterprise Cyber Threat Intelligence Platform",
  description:
    "Multi-Million ClickHouse IOC Warehouse, 9-Source Zero-N/A Federated Enrichment, MITRE ATT&CK APT Tracking, 12-Sector Pakistan & Global Intelligence, and PKCERT/CISA Advisory Studio.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@500;600;700&family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap"
          rel="stylesheet"
        />
      </head>
      <body className="font-sans antialiased bg-slate-950 text-slate-100 dark:bg-slate-950 dark:text-slate-100">
        {children}
      </body>
    </html>
  );
}
