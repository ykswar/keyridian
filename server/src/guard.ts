import type { CommandRule } from './commands.ts';

// Windows Guard is the script in server/guard that runs inside RDP sessions. What it
// sends comes from the server that people work on, so nothing in it is trusted.

/** Without a sign of life for this long, the guard counts as stopped. */
const SILENT_MS = 30_000;
/** How long signing in to Windows may take before the guard has to be there. */
const START_MS = 120_000;
const SAME_RULE_MS = 5000;
const WINDOW_AFTER_PROGRAM_MS = 10_000;
const MAX_LOGGED = 100;
const LOG_PERIOD_MS = 10_000;

/** Windows starts these by itself all the time. Rules see them, the log leaves them out. */
const BACKGROUND = new Set([
  'backgroundtaskhost', 'conhost', 'consent', 'csrss', 'ctfmon', 'dllhost', 'openconsole', 'runtimebroker', 'searchfilterhost', 'searchprotocolhost', 'sihost', 'smartscreen',
  'svchost', 'taskhostw', 'textinputhost', 'winlogon', 'wmiprvse',
]);

const BROWSERS = new Set(['chrome', 'firefox', 'msedge', 'msedgewebview2']);

export type GuardState = 'waiting' | 'active' | 'missing';

/** A program that started (p), a Control Panel page (s) or a window (w). */
export interface Opened {
  id: string;
  /** Without ".exe". */
  program: string;
  command: string;
  title: string;
  /** Known before, but with another title. */
  again: boolean;
}

export type GuardMessage = { t: 'hello' } | { t: 'beat' } | { t: 'stuck'; id: string } | ({ t: 'open' } & Opened);

export function readGuard(line: string): GuardMessage | null {
  let m: Record<string, unknown>;
  try {
    m = JSON.parse(line);
  } catch {
    return null;
  }
  if (!m || typeof m !== 'object') return null;
  if (m.t === 'hello' || m.t === 'beat') return { t: m.t };
  if (typeof m.id !== 'string' || !/^[psw]\d{1,20}$/.test(m.id)) return null;
  if (m.t === 'stuck') return { t: 'stuck', id: m.id };
  if (m.t !== 'open') return null;
  const text = (value: unknown, most: number) => (typeof value === 'string' ? value.replace(/[\0-\x1f\x7f]+/g, ' ').trim().slice(0, most) : '');
  return { t: 'open', id: m.id, program: text(m.program, 100), command: text(m.command, 1000), title: text(m.title, 300), again: m.again === true };
}

/** What a rule may read: the command line as Windows has it, and the name of the program with what comes after it, because a path can have spaces without quotes. */
export function readingsOf(o: Opened): string[] {
  if (!o.program) return o.command ? [o.command] : [];
  const file = `${o.program}.exe`.toLowerCase();
  const at = o.command.toLowerCase().indexOf(file);
  const rest = at < 0 ? '' : o.command.slice(at + file.length).replace(/^"/, '');
  return [...new Set([o.command, `"${o.program.replaceAll('"', '')}"${rest}`])].filter(Boolean);
}

/** How it reads in the log. */
export const describe = (o: Opened) => (o.id[0] === 'p' ? o.command || o.program : o.title ? `${o.title} (${o.program || 'unknown program'})` : o.program);

/** Keeps track of the guard in one session. */
export class GuardWatch {
  #started = Date.now();
  #last = 0;
  #expected: boolean;
  #programs = new Map<string, number>();
  #rules = new Map<string, number>();
  /** What had to be closed, and by which rule. */
  #closing = new Map<string, CommandRule>();
  #logged: number[] = [];
  #full = false;

  constructor(expected: boolean) {
    this.#expected = expected;
  }

  heard(): void {
    this.#last = Date.now();
  }

  state(now = Date.now()): GuardState {
    if (this.#last) return now - this.#last > SILENT_MS ? 'missing' : 'active';
    return now - this.#started > START_MS ? 'missing' : 'waiting';
  }

  /** True when a guard that should be there is not. */
  lost(now = Date.now()): boolean {
    return (this.#expected || !!this.#last) && this.state(now) === 'missing';
  }

  closing(id: string, rule: CommandRule): void {
    if (this.#closing.size > 1000) this.#closing.clear();
    this.#closing.set(id, rule);
  }

  couldNotClose(id: string): CommandRule | undefined {
    const rule = this.#closing.get(id);
    this.#closing.delete(id);
    return rule;
  }

  /** One click can start a program and open two windows. That is one violation. */
  isNews(rule: CommandRule, now = Date.now()): boolean {
    if (now - (this.#rules.get(rule.id) ?? 0) < SAME_RULE_MS) return false;
    this.#rules.set(rule.id, now);
    return true;
  }

  /** What to write to the log for something that was allowed, if anything. */
  entry(o: Opened, now = Date.now()): string | null {
    const program = o.program.toLowerCase();
    if (o.again && o.id[0] === 'w') return null;
    if (BACKGROUND.has(program)) return null;
    // Browsers start a process for every tab.
    if (BROWSERS.has(program) && (!o.command || / --type=/.test(o.command)) && o.id[0] === 'p') return null;
    // Only a frame: the app inside it, or the program that opened it, is reported by itself.
    if (o.id[0] === 'w' && (program === 'applicationframehost' || program === 'rundll32')) return null;
    if (o.id[0] === 'p') {
      if (this.#programs.size > 1000) this.#programs.clear();
      this.#programs.set(program, now);
    } else if (o.id[0] === 'w' && (program === 'explorer' || now - (this.#programs.get(program) ?? 0) < WINDOW_AFTER_PROGRAM_MS)) return null;
    this.#logged = this.#logged.filter((at) => now - at < LOG_PERIOD_MS);
    if (this.#logged.length >= MAX_LOGGED) {
      if (this.#full) return null;
      this.#full = true;
      return '(more programs at once than the log takes)';
    }
    this.#full = false;
    this.#logged.push(now);
    return describe(o);
  }
}
