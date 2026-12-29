import type { Metadata } from "next";
import { headers } from "next/headers";
import { Shell } from "@/components/Shell";
import { bffGet } from "@/lib/bff";
import { transportLabel, type Info } from "@/lib/api";
import "./globals.css";

export const metadata: Metadata = {
  title: "Chabi Notes",
  description: "A full-stack example: Next.js in front of a backend-for-frontend, signed in with Chabi.",
  referrer: "no-referrer",
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Reading the request makes every page render per request, which the CSP nonce
  // requires; Next.js applies the nonce to its own scripts.
  await headers();
  const info = await bffGet<Info>("/bff/info");
  return (
    <html lang="en">
      <body>
        <Shell transport={info ? transportLabel(info.transport) : ""}>{children}</Shell>
      </body>
    </html>
  );
}
