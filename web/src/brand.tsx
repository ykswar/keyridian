/** The product name and logo live only here (and in public/logo.svg), so both are easy to change. */
export const PRODUCT = 'Keyridian';

export function Logo({ size = 36 }: { size?: number }) {
  return (
    <svg aria-hidden="true" width={size} height={size} viewBox="0 0 48 48" fill="var(--mark)" style={{ flex: 'none' }}>
      <path d="M3 3h30v11H14v19H3z" />
      <path d="M45 45H15V34h19V15h11z" />
      <circle cx="24" cy="24" r="6" />
    </svg>
  );
}
