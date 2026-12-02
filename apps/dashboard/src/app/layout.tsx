import type { Metadata } from "next";
import type { ReactNode } from "react";
import { Nav } from "@/components/nav";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "PromptShield", template: "%s · PromptShield" },
  description:
    "Security dashboard for PromptShield: events, threats, configuration, playground, benchmarks and attack replay.",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen">
        <a
          href="#main"
          className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2"
        >
          Skip to content
        </a>
        <header className="border-b border-line bg-surface pt-3 md:hidden">
          <div className="px-6 pb-2 text-[15px] font-semibold text-ink">PromptShield</div>
          <Nav compact />
        </header>
        <div className="flex min-h-screen">
          <aside className="sticky top-0 hidden h-screen w-60 shrink-0 border-r border-line bg-surface px-3 py-6 md:block">
            <Nav />
          </aside>
          <main id="main" className="min-w-0 flex-1 px-5 py-8 md:px-10">
            <div className="mx-auto max-w-6xl">{children}</div>
          </main>
        </div>
      </body>
    </html>
  );
}
