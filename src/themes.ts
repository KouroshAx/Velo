import { ThemeId } from "./types";

export interface ThemeMeta {
  id: ThemeId;
  name: string;
  subtitle: string;
  bg: string;
  card: string;
  accent: string;
  upload: string;
  downFill: string;
  upFill: string;
  light: boolean;
}

export const THEMES: ThemeMeta[] = [
  {
    id: "obsidian",
    name: "Emerald Obsidian",
    subtitle: "Deep midnight slate with emerald glow",
    bg: "#0b0e13",
    card: "#12161f",
    accent: "#10b981",
    upload: "#818cf8",
    downFill: "rgba(16,185,129,0.26)",
    upFill: "rgba(129,140,248,0.20)",
    light: false,
  },
  {
    id: "cobalt",
    name: "Midnight Cobalt",
    subtitle: "Oceanic navy with electric sky accents",
    bg: "#080c16",
    card: "#0f1626",
    accent: "#38bdf8",
    upload: "#a78bfa",
    downFill: "rgba(56,189,248,0.25)",
    upFill: "rgba(167,139,250,0.20)",
    light: false,
  },
  {
    id: "oled",
    name: "Amethyst OLED",
    subtitle: "Pure pitch-black canvas with violet pulse",
    bg: "#040406",
    card: "#0c0c11",
    accent: "#a855f7",
    upload: "#22d3ee",
    downFill: "rgba(168,85,247,0.26)",
    upFill: "rgba(34,211,238,0.18)",
    light: false,
  },
  {
    id: "arctic",
    name: "Arctic Mist",
    subtitle: "Airy porcelain surfaces with deep teal",
    bg: "#f2f5f9",
    card: "#ffffff",
    accent: "#0d9488",
    upload: "#6366f1",
    downFill: "rgba(13,148,136,0.20)",
    upFill: "rgba(99,102,241,0.15)",
    light: true,
  },
];

export function getThemeMeta(id: ThemeId): ThemeMeta {
  return THEMES.find((t) => t.id === id) ?? THEMES[0];
}
