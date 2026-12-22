import type { TimeFormat } from "../modules/settings/stores/preferences";
export const formatRemaining = (expiresAt: number): string => {
  const secs = Math.max(0, expiresAt - Math.floor(Date.now() / 1000));
  return `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
};

const timeOptions = (timeFormat: TimeFormat): Intl.DateTimeFormatOptions => ({
  hour: "2-digit",
  minute: "2-digit",
  ...(timeFormat === "12h" ? { hour12: true } : timeFormat === "24h" ? { hour12: false } : {}),
});

export const formatCreated = (ts: number, timeFormat: TimeFormat): string => {
  return new Date(ts * 1000).toLocaleTimeString([], timeOptions(timeFormat));
};

export const formatDateTime = (ts: number, timeFormat: TimeFormat): string => {
  return new Date(ts * 1000).toLocaleString([], {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    ...timeOptions(timeFormat),
  });
};
