// A small set of line icons drawn for this app: 24×24, 1.75 stroke, round
// joins, in the current text colour. SVG attributes are not inline styles, so
// they are allowed by the Content-Security-Policy.

const paths = {
  notes: ["M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z", "M14 3v5h5", "M9 13h6", "M9 17h4"],
  chart: ["M3 20h18", "M6 20v-6", "M11 20V5", "M16 20v-9"],
  devices: ["M4 4h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z", "M8 21h8", "M12 17v4"],
  phone: ["M8 2h8a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z", "M11 18h2"],
  signout: ["M9 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h3", "M16 17l5-5-5-5", "M21 12H9"],
  trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12", "M9 7V4h6v3"],
  lock: ["M6 11h12a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1z", "M8 11V7a4 4 0 0 1 8 0v4"],
  check: ["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z", "M8.5 12.5l2.5 2.5 4.5-5"],
  info: ["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z", "M12 11v5", "M12 7.5h.01"],
  alert: ["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z", "M12 7.5v5", "M12 16h.01"],
  browser: ["M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z", "M2 9h20", "M5.5 6.5h.01", "M8.5 6.5h.01"],
  server: [
    "M4 3h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z",
    "M4 13h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1z",
    "M7 7h.01",
    "M7 17h.01",
  ],
  shield: ["M12 3l7 3v5c0 4.5-3 8.5-7 10c-4-1.5-7-5.5-7-10V6z", "M9 12l2 2 4-4"],
  refresh: ["M20 11a8 8 0 0 0-14.5-4.5L4 8", "M4 4v4h4", "M4 13a8 8 0 0 0 14.5 4.5L20 16", "M20 20v-4h-4"],
  plus: ["M12 5v14", "M5 12h14"],
} as const;

export type IconName = keyof typeof paths;

export function Icon({ name, className = "icon" }: { name: IconName; className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75}
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {paths[name].map((d) => <path key={d} d={d} />)}
    </svg>
  );
}

/** The Chabi mark (docs/brand.md): the blue key on its ink tile, as in app/icon.svg. */
export function BrandMark({ className = "brand-mark" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 96 96" aria-hidden="true" focusable="false">
      <rect width="96" height="96" rx="22" fill="#14171C" />
      <g fill="#007AFF" transform="translate(0 6)">
        <path fillRule="evenodd" d="M32 22a18 18 0 1 1 0 36a18 18 0 1 1 0-36ZM32 31a5.5 5.5 0 0 0-3.1 10L27 50h10l-1.9-9A5.5 5.5 0 0 0 32 31Z" />
        <path d="M46 35.5H78a4.5 4.5 0 0 1 0 9H72V58a3 3 0 0 1-3 3h-2a3 3 0 0 1-3-3V44.5H60V53a3 3 0 0 1-3 3h-2a3 3 0 0 1-3-3V44.5H46Z" />
      </g>
    </svg>
  );
}
