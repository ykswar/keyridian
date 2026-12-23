export interface Fields {
  user: string;
  password: string;
  submit: string;
}

export type Step = 'none' | 'loading' | 'ready' | 'user-sent' | 'sent' | 'waiting' | 'gone' | 'again' | 'bad-field';

/**
 * Runs inside the page, apart from the page's own scripts, and does the next step of a sign-in.
 * Its text goes to the browser, so it cannot use anything from outside itself.
 */
export function signInStep(username: string, password: string, fields: Fields, act: 'look' | 'fill' | 'check' | 'clear'): Step {
  const world = globalThis as unknown as { keyridianSent?: boolean };
  if (document.readyState !== 'complete') return 'loading';
  const usable = (el: Element | null): el is HTMLInputElement => {
    if (!(el instanceof HTMLInputElement) || el.disabled || el.readOnly) return false;
    const box = el.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && getComputedStyle(el).visibility !== 'hidden';
  };
  const inputs = [...document.querySelectorAll('input')].filter(usable);
  let secret: HTMLInputElement | undefined;
  let user: HTMLInputElement | undefined;
  try {
    const own = (selector: string) => [...document.querySelectorAll(selector)].find(usable);
    secret = fields.password ? own(fields.password) : inputs.find((i) => i.type === 'password' && i.autocomplete !== 'new-password');
    if (fields.user) user = own(fields.user);
  } catch {
    return 'bad-field';
  }
  // Only a field that hides what is in it may get the password.
  if (secret && secret.type !== 'password') return 'bad-field';
  const says = (i: HTMLInputElement) => /user|login|log-in|email|e-mail|account|uname|usr|nama|pengguna|akun/i.test(`${i.autocomplete} ${i.name} ${i.id} ${i.placeholder} ${i.getAttribute('aria-label') ?? ''}`);
  if (!fields.user) {
    const text = inputs.filter((i) => ['text', 'email', 'tel'].includes(i.type));
    const near = secret?.form ? text.filter((i) => i.form === secret.form) : text;
    const before = secret ? near.filter((i) => i.compareDocumentPosition(secret) & Node.DOCUMENT_POSITION_FOLLOWING) : near;
    user = before.findLast(says) ?? (secret ? before.at(-1) : undefined);
  }
  const put = (input: HTMLInputElement, value: string) => {
    if (input.value === value) return;
    input.focus();
    // The setter of the browser itself, so that frameworks that watch the field notice the change.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  };
  if (act === 'clear') {
    for (const input of document.querySelectorAll('input')) if (input.type === 'password' || input.value === password) put(input, '');
    return 'none';
  }
  if (act === 'check') return !secret ? 'gone' : world.keyridianSent ? 'waiting' : 'again';
  if (!secret && !user) return 'none';
  if (act === 'look') return 'ready';

  const submit = (input: HTMLInputElement) => {
    let button = fields.submit ? document.querySelector<HTMLElement>(fields.submit) : null;
    const visible = (el: HTMLElement) => el.getClientRects().length > 0;
    if (!button) {
      const inside = input.form ?? document;
      const buttons = [...inside.querySelectorAll<HTMLElement>('button, input[type=submit], input[type=button], [role=button]')].filter(visible);
      const says = (el: HTMLElement) => el.innerText || (el as HTMLInputElement).value || el.getAttribute('aria-label') || '';
      button = buttons.find((b) => /^\s*(log ?in|log ?on|sign ?in|masuk|next|continue|lanjut\w*|berikutnya)\s*$/i.test(says(b))) ?? (input.form ? buttons.find((b) => (b as HTMLButtonElement).type === 'submit') : undefined) ?? null;
    }
    if (button) button.click();
    else input.form?.requestSubmit();
  };
  if (user) put(user, username);
  if (secret) {
    put(secret, password);
    world.keyridianSent = true;
  }
  submit(secret ?? user!);
  return secret ? 'sent' : 'user-sent';
}
