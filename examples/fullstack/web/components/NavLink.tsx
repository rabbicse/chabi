"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Icon, type IconName } from "./Icon";

/** A top-bar link that marks itself as the current page. Presentation only. */
export function NavLink({ href, icon, children }: { href: string; icon: IconName; children: React.ReactNode }) {
  const current = usePathname() === href;
  return (
    <Link href={href} className="nav-link" aria-current={current ? "page" : undefined}>
      <Icon name={icon} />
      {children}
    </Link>
  );
}
