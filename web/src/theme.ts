export type Mode = 'light' | 'dark';

export const currentMode = (): Mode =>
  (localStorage.getItem('keyridian.mode') as Mode | null) ?? (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');

export function applyMode(mode: Mode = currentMode()): void {
  document.documentElement.dataset.mode = mode;
}

export function saveMode(mode: Mode): void {
  localStorage.setItem('keyridian.mode', mode);
  applyMode(mode);
}
