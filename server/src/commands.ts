import headless from '@xterm/headless';
import type { Terminal as HeadlessTerminal } from '@xterm/headless';
import type { Db } from './db.ts';
import { pageMatches } from './web.ts';

export type RuleAction = 'block' | 'suspend' | 'terminate';
export type AssetType = 'linux' | 'windows' | 'database' | 'network' | 'web';

export interface CommandRule {
  id: string;
  name: string;
  /** 'window' looks at window titles on a Windows desktop, 'page' at addresses in a web application, the others at commands. */
  kind: 'command' | 'contains' | 'window' | 'page';
  /** 'any' stands for everything but web applications, which have no commands. */
  platform: 'any' | 'linux' | 'windows' | 'web';
  patterns: string[];
  action: RuleAction;
  note: string;
  enabled: boolean;
  enclave_ids: string[];
  archetype_ids: string[];
}

export interface Scope {
  type: AssetType;
  enclaveId: string | null;
  archetypeId: string;
}

// Reading a command line

/** Commands that run another command, with their options that take a value. */
const WRAPPERS: Record<string, string> = {
  sudo: 'ughpCTUDRrt', doas: 'uC', env: 'uCS', nohup: '', time: 'fo', exec: 'a', command: '', builtin: '', nice: 'n', ionice: 'cnp', setsid: '', stdbuf: 'ioe',
  timeout: 'ks', xargs: 'InPLdsaE', watch: 'n', strace: 'eop', busybox: '', chroot: '', start: '',
};
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'su', 'runuser']);
const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{', '(', '&']);
const FIRST_ARGUMENT_IS_NOT_THE_COMMAND = new Set(['timeout', 'chroot']);

const baseName = (word: string, windows: boolean) => (windows ? word.split(/[\\/]/).pop()!.replace(/\.(exe|com|cmd|bat|ps1)$/i, '') : word.split('/').pop()!);

/** Splits a line into simple commands, each a list of words with the quotes taken off. */
function split(line: string, windows: boolean): string[][] {
  const escape = windows ? '`' : '\\';
  const commands: string[][] = [[]];
  let word = '';
  let started = false;
  let quote = '';
  const endWord = () => {
    if (started) commands.at(-1)!.push(word);
    word = '';
    started = false;
  };
  const endCommand = () => {
    endWord();
    if (commands.at(-1)!.length) commands.push([]);
  };
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote === "'") {
      if (c === "'") quote = '';
      else word += c;
    } else if (c === escape && i + 1 < line.length) {
      word += line[++i];
      started = true;
    } else if ((c === '$' && line[i + 1] === '(') || (c === '`' && !windows)) {
      // Command substitution runs inside double quotes too.
      if (c === '$') i++;
      quote = '';
      endCommand();
    } else if (quote) {
      if (c === quote) quote = '';
      else word += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      started = true;
    } else if (/[;|&()\n]/.test(c)) endCommand();
    else if (/[\s<>]/.test(c)) endWord();
    else {
      word += c;
      started = true;
    }
  }
  endCommand();
  return commands.filter((c) => c.length);
}

/** Every command a line runs, looking through sudo, env, `bash -c "..."`, pipes, substitutions and the like. */
export function commandsIn(line: string, type: AssetType, depth = 0): string[][] {
  const windows = type === 'windows';
  const found: string[][] = [];
  if (depth > 5) return found;
  for (let words of split(line, windows)) {
    for (;;) {
      while (words.length && (KEYWORDS.has(words[0]) || /^\w+=/.test(words[0]))) words = words.slice(1);
      if (!words.length) break;
      const name = baseName(words[0], windows).toLowerCase();
      found.push(words);
      const at = words.findIndex((w, i) => i > 0 && /^-(exec|execdir|ok|okdir)$/.test(w));
      if (name === 'find' && at > 0) {
        words = words.slice(at + 1);
        continue;
      }
      if (name === 'eval' || (windows && (name === 'iex' || name === 'invoke-expression'))) {
        found.push(...commandsIn(words.slice(1).join(' '), type, depth + 1));
        break;
      }
      const inner = words.findIndex((w, i) => i > 0 && (windows ? /^([/-]c|\/k|-command)$/i.test(w) : /^-[a-z]*c$/.test(w)));
      if (inner > 0 && (SHELLS.has(name) || (windows && ['cmd', 'powershell', 'pwsh'].includes(name)))) {
        found.push(...commandsIn(words.slice(inner + 1).join(' '), type, depth + 1));
        break;
      }
      const valued = WRAPPERS[name];
      if (valued === undefined || !Object.hasOwn(WRAPPERS, name)) break;
      let next = 1;
      while (next < words.length && words[next].startsWith('-')) {
        const option = words[next++];
        if (option === '--') break;
        // "-u root" has its value in the next word, "-uroot" and "--user=root" do not.
        if (/^-\w$/.test(option) && valued.includes(option[1])) next++;
      }
      if (FIRST_ARGUMENT_IS_NOT_THE_COMMAND.has(name)) next++;
      words = words.slice(next);
    }
  }
  return found;
}

/** `*` stands for any text. Two pointers instead of a regular expression, so no pattern can make it slow. */
export function glob(pattern: string, text: string): boolean {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < text.length) {
    if (pattern[p] === '*') {
      star = p++;
      mark = t;
    } else if (pattern[p] === text[t]) {
      p++;
      t++;
    } else if (star >= 0) {
      p = star + 1;
      t = ++mark;
    } else return false;
  }
  while (pattern[p] === '*') p++;
  return p === pattern.length;
}

/** The words of the pattern have to appear in order, starting with the command itself. */
function matchesCommand(pattern: string[], words: string[], type: AssetType): boolean {
  const fold = (s: string) => (type === 'windows' || type === 'network' ? s.toLowerCase() : s);
  const same = (want: string, got: string) => {
    const [w, g] = [fold(want), fold(got)];
    // Network devices accept shortened commands, such as "rel" for "reload".
    return glob(w, g) || (type === 'network' && g.length >= 3 && w.startsWith(g));
  };
  if (!same(pattern[0], baseName(words[0], type === 'windows'))) return false;
  let at = 1;
  for (const want of pattern.slice(1)) {
    while (at < words.length && !same(want, words[at])) at++;
    if (at++ >= words.length) return false;
  }
  return true;
}

export function ruleMatches(rule: Pick<CommandRule, 'kind' | 'patterns'>, line: string, type: AssetType): boolean {
  if (rule.kind === 'contains') return rule.patterns.some((p) => line.toLowerCase().includes(p.toLowerCase()));
  if (rule.kind === 'window') return false;
  if (rule.kind === 'page') return rule.patterns.some((p) => pageMatches(p, line));
  const commands = commandsIn(line, type);
  return rule.patterns.some((p) => commands.some((words) => matchesCommand(p.trim().split(/\s+/), words, type)));
}

export const titleMatches = (rule: Pick<CommandRule, 'kind' | 'patterns'>, title: string): boolean =>
  rule.kind === 'window' && rule.patterns.some((p) => glob(`*${p.toLowerCase()}*`, title.toLowerCase()));

const STRENGTH: Record<RuleAction, number> = { block: 0, suspend: 1, terminate: 2 };

/** The rules, kept in memory so that a change applies to sessions that are already open. */
export class CommandRules {
  #db: Db;
  #rules: CommandRule[] = [];

  constructor(db: Db) {
    this.#db = db;
  }

  async load(): Promise<void> {
    this.#rules = await this.#db.rows<CommandRule>('SELECT * FROM command_rules WHERE enabled');
  }

  /** The strictest rule that any of the readings of a line breaks, or the title of a window. */
  find(lines: string[], scope: Scope, title = ''): CommandRule | null {
    let strictest: CommandRule | null = null;
    for (const rule of this.#rules) {
      if (rule.platform === 'any' ? scope.type === 'web' : rule.platform !== scope.type) continue;
      if (rule.enclave_ids.length && !(scope.enclaveId && rule.enclave_ids.includes(scope.enclaveId))) continue;
      if (rule.archetype_ids.length && !rule.archetype_ids.includes(scope.archetypeId)) continue;
      if (strictest && STRENGTH[rule.action] <= STRENGTH[strictest.action]) continue;
      if ((title && titleMatches(rule, title)) || lines.some((line) => ruleMatches(rule, line, scope.type))) strictest = rule;
    }
    return strictest;
  }
}

// Following a terminal

const MAX_COMMAND = 4000;
const ECHO_WAIT_MS = 1000;
const QUIET_MS = 50;
const NO_ECHO_MS = 200;

/** Keys that make a shell run the line: Enter, Ctrl-J and Ctrl-O. */
export const RUNS_LINE = /[\r\n\x0f]/;
export const HIDDEN = '(hidden input)';

export interface Submitted {
  /** What goes into the command log. HIDDEN stands for input the server did not show, such as a password. Null when there is nothing to log. */
  command: string | null;
  /** Every way to read the line. A rule applies when it matches any of them. */
  readings: string[];
}

/**
 * Works out what a person is about to run. Keystrokes alone miss history and tab
 * completion, so this keeps a copy of the screen and reads the line from it. Both
 * readings are checked: the screen can hide what is typed, and keys can be edited.
 */
export class CommandReader {
  #term: HeadlessTerminal;
  #typed = '';
  /** False once a key was used that only the server can interpret, such as an arrow or Tab. */
  #plain = true;
  /** Where the cursor stood when the line began. */
  #start: { marker: { line: number; dispose(): void } | undefined; column: number } | null = null;
  /** Earlier part of a command that a backslash carries over several lines. */
  #carried = '';
  #lastOutput = 0;
  #lastKey = 0;
  /** Characters the screen copy has not worked through yet. */
  waiting = 0;

  constructor(cols: number, rows: number) {
    this.#term = new headless.Terminal({ cols, rows, scrollback: 500, allowProposedApi: true });
  }

  output(text: string): void {
    this.#lastOutput = performance.now();
    this.waiting += text.length;
    this.#term.write(text, () => (this.waiting -= text.length));
  }

  resize(cols: number, rows: number): void {
    this.#term.resize(cols, rows);
  }

  dispose(): void {
    this.#term.dispose();
  }

  #settled = () => new Promise<void>((resolve) => this.#term.write('', resolve));

  #forgetStart(): void {
    this.#start?.marker?.dispose();
    this.#start = null;
  }

  /** Call before keys are sent to the server. */
  async keys(text: string): Promise<void> {
    this.#lastKey = performance.now();
    if (!this.#start) {
      await this.#settled();
      this.#start = { marker: this.#term.registerMarker(0), column: this.#term.buffer.active.cursorX };
    }
    for (const key of text.match(/\x1b(?:\[[0-?]*[ -/]*[@-~]|O.|.)?|[^]/gu) ?? []) {
      if (key === '\x7f' || key === '\b') this.#typed = [...this.#typed].slice(0, -1).join('');
      else if (key === '\x03') {
        this.#typed = this.#carried = '';
        this.#plain = true;
        this.#forgetStart();
      } else if (key === '\x15') this.#typed = '';
      else if (key === '\x17') this.#typed = this.#typed.replace(/\S*\s*$/, '');
      else if (key === '\x1b[200~' || key === '\x1b[201~') continue; // Marks around pasted text.
      else if (key < ' ' || key.startsWith('\x1b')) this.#plain = false;
      else if (this.#typed.length < MAX_COMMAND) this.#typed += key;
    }
  }

  /** The line the cursor is on, joined over the rows it wraps across. */
  #line(): { sinceStart: string | null; afterPrompt: string; hasPrompt: boolean } {
    const buffer = this.#term.buffer.active;
    let first = buffer.baseY + buffer.cursorY;
    let last = first;
    while (first > 0 && buffer.getLine(first)?.isWrapped) first--;
    while (buffer.getLine(last + 1)?.isWrapped) last++;
    const read = (from: number, column: number) => {
      let text = '';
      for (let y = from; y <= last; y++) text += buffer.getLine(y)?.translateToString(y === last, y === from ? column : 0) ?? '';
      return text.trim();
    };
    const whole = read(first, 0);
    const search = /^\((?:reverse|failed reverse|i|failed i)-(?:i-)?search\)`.*?': (.*)$/.exec(whole);
    const prompt = /^.*?[$#%>](?:\s|$)/.exec(whole);
    const mark = this.#start?.marker?.line ?? -1;
    return {
      sinceStart: !search && mark >= first && mark <= last ? read(mark, this.#start!.column) : null,
      afterPrompt: search ? search[1] : whole.slice(prompt?.[0].length ?? 0).trim(),
      hasPrompt: !!search || !!prompt,
    };
  }

  /** Call when a key that runs the line was pressed, before it is sent. Waits for the server to show what was typed. */
  async submit(key: string): Promise<Submitted> {
    const typed = this.#typed.trim();
    const from = performance.now();
    let line = this.#line();
    let echoed = false;
    if (typed || !this.#plain) {
      for (;;) {
        await this.#settled();
        line = this.#line();
        echoed = !!typed && (line.sinceStart ?? line.afterPrompt).includes(typed);
        const now = performance.now();
        if (now - from > ECHO_WAIT_MS || (this.#plain && echoed)) break;
        // The server answered the last key and is done drawing.
        if (this.#lastOutput > this.#lastKey && now - this.#lastOutput > (this.#plain ? NO_ECHO_MS : QUIET_MS)) break;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
    }
    const fullScreen = this.#term.buffer.active.type === 'alternate';
    let command: string | null = null;
    const readings = [typed];
    if (typed || !this.#plain) {
      // An editor moves the cursor over text that nobody typed, so there the screen only counts behind a prompt, as in tmux.
      if (!fullScreen) readings.push(line.sinceStart ?? '', line.afterPrompt);
      else if (line.hasPrompt) readings.push(line.afterPrompt);
      if (this.#plain && echoed) command = typed;
      else if (!this.#plain && (!fullScreen || line.hasPrompt)) command = line.sinceStart ?? line.afterPrompt;
      if (!command && typed && !fullScreen) command = HIDDEN;
    }
    const whole = this.#carried ? readings.map((r) => this.#carried + r) : [];
    const longest = command && command !== HIDDEN ? command : typed;
    this.#carried = /(^|[^\\])(\\\\)*\\$/.test(longest) ? (this.#carried + longest.slice(0, -1)).slice(-MAX_COMMAND) : '';
    this.#forgetStart();
    this.#typed = '';
    // Ctrl-O puts the next line from history on the prompt.
    this.#plain = key !== '\x0f';
    return { command: command?.slice(0, MAX_COMMAND) || null, readings: [...new Set([...readings, ...whole])].filter(Boolean) };
  }

  /** Call when a line was held back. What is left of it on the prompt has to be read again before it can run. */
  held(): void {
    this.#plain = false;
  }
}
