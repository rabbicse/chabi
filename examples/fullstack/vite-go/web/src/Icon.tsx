// Line icons: 24x24, 1.75 stroke, in the current text colour.
const paths = {
  trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12", "M9 7V4h6v3"],
  lock: ["M6 11h12a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1z", "M8 11V7a4 4 0 0 1 8 0v4"],
  check: ["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z", "M8.5 12.5l2.5 2.5 4.5-5"],
  info: ["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z", "M12 11v5", "M12 7.5h.01"],
  alert: ["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z", "M12 7.5v5", "M12 16h.01"],
} as const;

export type IconName = keyof typeof paths;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75}
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {paths[name].map((d) => <path key={d} d={d} />)}
    </svg>
  );
}

export function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 96 96" aria-hidden="true" focusable="false">
      <rect width="96" height="96" rx="22" fill="#14171C" />
      <g fill="#007AFF" transform="translate(0 6)">
        <path fillRule="evenodd" d="M32 22a18 18 0 1 1 0 36a18 18 0 1 1 0-36ZM32 31a5.5 5.5 0 0 0-3.1 10L27 50h10l-1.9-9A5.5 5.5 0 0 0 32 31Z" />
        <path d="M46 35.5H78a4.5 4.5 0 0 1 0 9H72V58a3 3 0 0 1-3 3h-2a3 3 0 0 1-3-3V44.5H60V53a3 3 0 0 1-3 3h-2a3 3 0 0 1-3-3V44.5H46Z" />
      </g>
    </svg>
  );
}
