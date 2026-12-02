"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  FlaskConical,
  Gauge,
  ListFilter,
  Radar,
  Settings2,
  ShieldCheck,
  Swords,
} from "lucide-react";

const ITEMS = [
  { href: "/", label: "Overview", icon: Gauge },
  { href: "/threats", label: "Threat intelligence", icon: Radar },
  { href: "/events", label: "Security events", icon: ListFilter },
  { href: "/config", label: "Detector config", icon: Settings2 },
  { href: "/playground", label: "Playground", icon: FlaskConical },
  { href: "/benchmarks", label: "Benchmarks", icon: Activity },
  { href: "/replay", label: "Attack replay", icon: Swords },
] as const;

export function Nav({ compact = false }: { compact?: boolean }) {
  const pathname = usePathname();
  if (compact) {
    // Small screens: one scrollable row of links under the brand.
    return (
      <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-3 pb-2">
        {ITEMS.map(({ href, label }) => {
          const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
          return (
            <Link
              key={href}
              href={href}
              aria-current={active ? "page" : undefined}
              className={`whitespace-nowrap rounded-md px-2.5 py-1.5 text-xs ${active ? "bg-surface-2 font-medium text-ink" : "text-ink-2"}`}
            >
              {label}
            </Link>
          );
        })}
      </nav>
    );
  }
  return (
    <nav aria-label="Main" className="flex flex-col gap-1">
      <Link
        href="/"
        className="mb-6 flex items-center gap-2 px-3 text-[15px] font-semibold text-ink"
      >
        <ShieldCheck aria-hidden className="size-5 text-series-1" />
        PromptShield
      </Link>
      {ITEMS.map(({ href, label, icon: Icon }) => {
        const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
        return (
          <Link
            key={href}
            href={href}
            aria-current={active ? "page" : undefined}
            className={`flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors ${
              active
                ? "bg-surface-2 font-medium text-ink"
                : "text-ink-2 hover:bg-surface-2 hover:text-ink"
            }`}
          >
            <Icon aria-hidden className="size-4 shrink-0" />
            {label}
          </Link>
        );
      })}
    </nav>
  );
}
