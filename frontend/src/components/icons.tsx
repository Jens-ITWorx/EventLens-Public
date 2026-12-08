import type { SVGProps } from "react";

export type IconName =
  | "analysis"
  | "timeline"
  | "hunting"
  | "reports"
  | "settings"
  | "file"
  | "upload"
  | "demo"
  | "search"
  | "clock"
  | "warning"
  | "arrow-left"
  | "arrow-right"
  | "reset"
  | "info"
  | "export"
  | "check"
  | "privacy";

type IconProps = SVGProps<SVGSVGElement> & { name: IconName; title?: string };

const ICON_PROPS = {
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.8,
  strokeLinecap: "round" as const,
  strokeLinejoin: "round" as const,
};

export function Icon({ name, title, ...props }: IconProps) {
  const content = {
    analysis: (
      <>
        <path {...ICON_PROPS} d="M4 5h16v14H4z" />
        <path {...ICON_PROPS} d="M7 15h2m3-4h2m3-3h0" />
        <circle cx="8" cy="15" r="1" fill="currentColor" />
        <circle cx="13" cy="11" r="1" fill="currentColor" />
        <circle cx="18" cy="8" r="1" fill="currentColor" />
      </>
    ),
    timeline: (
      <>
        <path {...ICON_PROPS} d="M5 5v14M12 5v14M19 5v14" />
        <circle cx="5" cy="9" r="2" fill="currentColor" />
        <circle cx="12" cy="15" r="2" fill="currentColor" />
        <circle cx="19" cy="7" r="2" fill="currentColor" />
      </>
    ),
    hunting: (
      <>
        <circle {...ICON_PROPS} cx="10.5" cy="10.5" r="5.5" />
        <path {...ICON_PROPS} d="m15 15 5 5M4 4l2 2m12 12 2 2" />
      </>
    ),
    reports: (
      <>
        <path {...ICON_PROPS} d="M6 3h8l4 4v14H6z" />
        <path {...ICON_PROPS} d="M14 3v5h5M9 12h6m-6 4h6" />
      </>
    ),
    settings: (
      <>
        <path {...ICON_PROPS} d="M5 7h14M5 12h14M5 17h14" />
        <circle {...ICON_PROPS} cx="9" cy="7" r="2" />
        <circle {...ICON_PROPS} cx="15" cy="12" r="2" />
        <circle {...ICON_PROPS} cx="11" cy="17" r="2" />
      </>
    ),
    file: (
      <>
        <path {...ICON_PROPS} d="M6 3h8l4 4v14H6z" />
        <path {...ICON_PROPS} d="M14 3v5h5" />
      </>
    ),
    upload: (
      <>
        <path {...ICON_PROPS} d="M12 16V4m0 0L8 8m4-4 4 4M5 20h14" />
      </>
    ),
    demo: (
      <>
        <path {...ICON_PROPS} d="M12 3 20 8v8l-8 5-8-5V8z" />
        <path {...ICON_PROPS} d="m10 9 5 3-5 3z" fill="currentColor" stroke="none" />
      </>
    ),
    search: (
      <>
        <circle {...ICON_PROPS} cx="10.5" cy="10.5" r="6" />
        <path {...ICON_PROPS} d="m15 15 5 5" />
      </>
    ),
    clock: (
      <>
        <circle {...ICON_PROPS} cx="12" cy="12" r="8" />
        <path {...ICON_PROPS} d="M12 7v5l3 2" />
      </>
    ),
    warning: (
      <>
        <path {...ICON_PROPS} d="M12 3 22 20H2L12 3Z" />
        <path {...ICON_PROPS} d="M12 8v5m0 3v.2" />
      </>
    ),
    "arrow-left": <path {...ICON_PROPS} d="m14 5-7 7 7 7" />,
    "arrow-right": <path {...ICON_PROPS} d="m10 5 7 7-7 7" />,
    reset: (
      <>
        <path {...ICON_PROPS} d="M4 12a8 8 0 1 0 2-5.3" />
        <path {...ICON_PROPS} d="M4 4v4h4" />
      </>
    ),
    info: (
      <>
        <circle {...ICON_PROPS} cx="12" cy="12" r="8" />
        <path {...ICON_PROPS} d="M12 10v5m0-8v.2" />
      </>
    ),
    export: (
      <>
        <path {...ICON_PROPS} d="M12 3v12m0 0 4-4m-4 4-4-4M5 20h14" />
      </>
    ),
    check: <path {...ICON_PROPS} d="m5 12 4.2 4.2L19.5 6" />,
    privacy: (
      <>
        <path {...ICON_PROPS} d="M12 3 20 6v5c0 4.8-3.2 8.2-8 10-4.8-1.8-8-5.2-8-10V6l8-3Z" />
        <path {...ICON_PROPS} d="m8.5 12 2.2 2.2 4.8-4.8" />
      </>
    ),
  }[name];
  return (
    <svg viewBox="0 0 24 24" aria-hidden={title ? undefined : true} role={title ? "img" : undefined} {...props}>
      {title ? <title>{title}</title> : null}
      {content}
    </svg>
  );
}

/** The canonical evidence-lens mark, shared by the browser package and topbar. */
export function EventLensMark(props: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 64 64" aria-hidden="true" {...props}>
      <circle cx="27" cy="27" r="16" fill="none" stroke="#65d9d0" strokeWidth="5" />
      <path d="M16 29h22" fill="none" stroke="#dff8f5" strokeWidth="2.7" strokeLinecap="round" />
      <circle cx="20" cy="29" r="2.4" fill="#65d9d0" />
      <circle cx="27" cy="29" r="2.4" fill="#65d9d0" />
      <circle cx="34" cy="29" r="2.4" fill="#65d9d0" />
      <path d="m39 39 12 12" fill="none" stroke="#f4b860" strokeWidth="6" strokeLinecap="round" />
    </svg>
  );
}
