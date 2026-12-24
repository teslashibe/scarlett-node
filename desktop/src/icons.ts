const paths: Record<string, string> = {
  users:
    "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M22 21v-2a4 4 0 0 0-3-3.87 M16 3.13a4 4 0 0 1 0 7.75 M13 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0",
  globe: "M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M2 12h20M12 2c5.5 5 5.5 15 0 20-5.5-5-5.5-15 0-20Z",
  route:
    "M5 8v6a4 4 0 0 0 4 4h6M5 8v1a3 3 0 0 0 3 3h3a4 4 0 0 0 4-4V6h1M8 5a3 3 0 1 1-6 0 3 3 0 0 1 6 0M22 6a3 3 0 1 1-6 0 3 3 0 0 1 6 0M22 18a3 3 0 1 1-6 0 3 3 0 0 1 6 0",
  activity: "M2 12h5l3-9 4 18 3-9h5",
  settings:
    "M9 4l1-2h4l1 2 2 1 2.4-.1 2 3.3L20 10v4l1.4 1.8-2 3.3L17 19l-2 1-1 2h-4l-1-2-2-1-2.4.1-2-3.3L4 14v-4L2.6 8.2l2-3.3L7 5zM16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0",
  plus: "M5 12h14 M12 5v14",
  up: "M5 11l7-7 7 7M12 4v16",
  down: "M5 13l7 7 7-7M12 20V4",
  drop: "M6 9l6 6 6-6",
  right: "M9 5l7 7-7 7",
  back: "M15 5l-7 7 7 7",
  close: "M6 6l12 12M6 18 18 6",
  upload: "M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4M12 3v12M7 8l5-5 5 5",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0M15 15l6 6",
  arrow: "M6 18 18 6M6 6h12v12",
  check: "M4 12l5 5L20 6",
  info: "M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M12 11v5M12 7.5v.15",
  clock: "M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M12 6v6l4 2",
  alert: "M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M12 7v6M12 17v.1",
  busy: "M3 10v4M9 5v14M15 7v10M21 10v4",
  pause: "M8 5v14m8-14v14",
  play: "M6 4l13 8-13 8z",
  stop: "M5 5h14v14H5z",
  menu: "M4 6h16M4 12h16M4 18h16",
  reset: "M3 11a9 9 0 1 1 2 7M3 4v7h7",
  doc: "M5 2h10l4 4v16H5zM9 11h6M9 15h6M9 7h2",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3M12 14v3",
  link: "M10 14a4 4 0 0 0 6 0l4-4a4 4 0 0 0-6-6l-2 2M14 10a4 4 0 0 0-6 0l-4 4a4 4 0 0 0 6 6l2-2",
  more: "M4 12h.1M12 12h.1M20 12h.1",
  device: "M3 4h18v13H3zM12 17v4M8 21h8",
};
export const icon = (name: string, n = 16, cl = "") =>
  `<svg aria-hidden="true" class="${cl}" width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${name === "more" ? 3.5 : name === "busy" ? 2.6 : 1.8}" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`;
export function logo(s: string, n = 19) {
  const shape =
    s === "r"
      ? '<circle cx="12" cy="12" r="12" fill="#f65324"/><path d="m12 10 1.3-5 4 1" stroke="white" fill="none" stroke-width="1.15"/><g fill="white"><circle cx="17.9" cy="6.1" r="1.7"/><circle cx="5.5" cy="12" r="2.4"/><circle cx="18.5" cy="12" r="2.4"/><ellipse cx="12" cy="14" rx="7.65" ry="5.25"/></g><g fill="#ec481c"><circle cx="9.1" cy="13.2" r="1.29"/><circle cx="14.9" cy="13.2" r="1.29"/></g><path d="M9 16q3 2.3 6 0" stroke="#ec481c" stroke-width="1.05" fill="none" stroke-linecap="round"/>'
      : '<path fill="#f1f2f4" d="M2 2h6.4l5.1 6.9 6-6.9H22l-7.4 8.5L22.7 22h-6.5l-5.7-7.9L3.6 22H1l8.4-9.5zM5.1 3.6l12 16.8h2.5L7.5 3.6z" fill-rule="evenodd"/>';
  return `<svg aria-label="${service(s)}" role="img" width="${n}" height="${n}" viewBox="0 0 24 24">${shape}</svg>`;
}
const service = (s: string) => (s === "r" ? "Reddit" : "X");
