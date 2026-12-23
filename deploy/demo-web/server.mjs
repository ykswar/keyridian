// A small web application to practise on: sign in, look at people, remove one.
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';

const USER = process.env.DEMO_USER ?? 'webadmin';
const PASSWORD = process.env.DEMO_PASSWORD ?? 'Web-demo-1';
const signedIn = new Set();
let people = ['Rani', 'Dimas', 'Sari'];

const page = (title, body) => `<!doctype html><html lang="en"><meta charset="utf-8"><title>${title}</title>
<style>body{font:16px system-ui;margin:0;background:#eef2f5;color:#1c2730}header{background:#14506b;color:#fff;padding:14px 24px;display:flex;gap:20px}header a{color:#fff}main{padding:24px;max-width:640px}form,ul{display:grid;gap:12px;padding:0;list-style:none}input,button{font:inherit;padding:10px;border:1px solid #8296a3;border-radius:4px}button{background:#14506b;color:#fff;cursor:pointer}li{background:#fff;padding:12px;display:flex;justify-content:space-between;align-items:center}</style>
${body}</html>`;
const inside = (title, body) => page(title, `<header><b>Demo shop</b><a href="/people">People</a><a href="/settings">Settings</a><a href="#/orders" id="orders">Orders</a></header><main><h1>${title}</h1>${body}</main>`);

const server = createServer({ key: readFileSync(process.env.DEMO_KEY ?? 'key.pem'), cert: readFileSync(process.env.DEMO_CERT ?? 'cert.pem') }, async (req, res) => {
  const { pathname } = new URL(req.url, 'https://demo');
  const token = /session=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1];
  const html = (status, text, headers = {}) => res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers }).end(text);
  const signIn = (note = '') => html(note ? 401 : 200, page('Sign in', `<main><h1>Demo shop</h1><p role="alert">${note}</p><form method="post" action="/login"><input name="username" placeholder="Username"><input name="password" type="password" placeholder="Password"><button>Sign in</button></form></main>`));
  if (pathname === '/login' && req.method === 'POST') {
    let body = '';
    for await (const chunk of req) if ((body += chunk).length > 10_000) return req.destroy();
    const form = new URLSearchParams(body);
    if (form.get('username') !== USER || form.get('password') !== PASSWORD) return signIn('Wrong username or password.');
    const id = randomUUID();
    signedIn.add(id);
    return html(302, '', { location: '/people', 'set-cookie': `session=${id}; Secure; HttpOnly; SameSite=Strict; Path=/` });
  }
  if (!signedIn.has(token)) return pathname === '/login' ? signIn() : html(302, '', { location: '/login' });
  if (pathname.startsWith('/api/people/') && req.method === 'DELETE') {
    people = people.filter((p) => p !== decodeURIComponent(pathname.slice(12)));
    return res.writeHead(204).end();
  }
  if (pathname === '/settings') return html(200, inside('Settings', '<p>Only the owner should be here.</p>'));
  if (pathname === '/people') {
    return html(200, inside('People', `<ul>${people.map((p) => `<li>${p}<button data-name="${p}">Remove</button></li>`).join('')}</ul><img alt="" src="https://cdn.example.com/logo.png" width="1" height="1">
<script>for (const b of document.querySelectorAll('button')) b.onclick = async () => { const r = await fetch('/api/people/' + b.dataset.name, { method: 'DELETE' }).catch(() => null); if (r?.ok) b.parentElement.remove(); };</script>`));
  }
  return html(302, '', { location: '/people' });
});
server.listen(Number(process.env.PORT ?? 8443), process.env.HOST ?? '0.0.0.0');
