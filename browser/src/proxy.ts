import { lookup } from 'node:dns/promises';
import { createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { BlockList, connect, isIP } from 'node:net';
import type { Socket } from 'node:net';
import { networkInterfaces } from 'node:os';

/** Reads one line of the list: "cdn.example.com", "*.example.com" or "sso.example.com:8443". Without a port, only the usual two count. */
export function allows(entry: string, host: string, port: number): boolean {
  const at = /^(.*?)(?::(\d+))?$/.exec(entry.toLowerCase())!;
  const name = at[1].replace(/^\[|\]$/g, '');
  if (at[2] ? Number(at[2]) !== port : port !== 443 && port !== 80) return false;
  return name.startsWith('*.') ? host.endsWith(name.slice(1)) && host.length > name.length - 1 : host === name;
}

/** Addresses that no page may reach, whatever its name says: this container, cloud metadata, and the network that Keyridian and guacd use. */
export function innerAddresses(controlAddress: string): BlockList {
  const list = new BlockList();
  list.addSubnet('0.0.0.0', 8, 'ipv4');
  list.addSubnet('127.0.0.0', 8, 'ipv4');
  list.addSubnet('169.254.0.0', 16, 'ipv4');
  list.addSubnet('224.0.0.0', 3, 'ipv4');
  list.addAddress('::', 'ipv6');
  list.addAddress('::1', 'ipv6');
  list.addSubnet('fe80::', 10, 'ipv6');
  list.addSubnet('ff00::', 8, 'ipv6');
  for (const addresses of Object.values(networkInterfaces())) {
    if (!addresses?.some((a) => a.address === controlAddress)) continue;
    for (const a of addresses) if (a.cidr) list.addSubnet(a.address, Number(a.cidr.split('/')[1]), a.family === 'IPv6' ? 'ipv6' : 'ipv4');
  }
  return list;
}

const isInner = (inner: BlockList, address: string) => inner.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4');

/**
 * The only way out for one browser. It lets the browser reach the hosts of the asset and nothing else.
 * Encrypted traffic passes through as it is, so the certificate check stays with the browser.
 */
export async function startProxy(allowed: string[], inner: BlockList, onRefused: (host: string) => void): Promise<{ port: number; close: () => void }> {
  const open = new Set<Socket>();
  const reach = async (host: string, port: number): Promise<string | null> => {
    const name = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!allowed.some((entry) => allows(entry, name, port))) {
      onRefused(port === 443 || port === 80 ? name : `${name}:${port}`);
      return null;
    }
    const { address } = await lookup(name);
    return isInner(inner, address) ? null : address;
  };
  const server = createServer(async (req, res) => {
    const refuse = (status: number, text: string) => {
      if (!res.headersSent) res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' });
      res.end(text);
    };
    try {
      const url = new URL(req.url ?? '');
      if (url.protocol !== 'http:') return refuse(400, 'Not supported.');
      const port = Number(url.port || 80);
      const address = await reach(url.hostname, port);
      if (!address) return refuse(403, `Keyridian does not let this session open ${url.host}. An administrator can allow it for this asset.`);
      const { 'proxy-connection': _, 'proxy-authorization': __, ...headers } = req.headers;
      const out = httpRequest({ host: address, port, method: req.method, path: url.pathname + url.search, headers: { ...headers, host: url.host } }, (answer) => {
        res.writeHead(answer.statusCode ?? 502, answer.rawHeaders);
        answer.pipe(res);
      });
      out.on('error', () => refuse(502, 'The server does not answer.'));
      res.on('close', () => out.destroy());
      req.pipe(out);
    } catch {
      refuse(502, 'The server does not answer.');
    }
  });
  server.on('connect', async (req, client: Socket, head: Buffer) => {
    client.on('error', () => {});
    try {
      const target = new URL(`tcp://${req.url}`);
      const port = Number(target.port || 443);
      const address = await reach(target.hostname, port);
      if (!address) return client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      const out = connect({ host: address, port });
      open.add(out);
      out.on('close', () => (open.delete(out), client.destroy()));
      out.on('error', () => client.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'));
      client.on('close', () => out.destroy());
      out.on('connect', () => {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        out.write(head);
        client.pipe(out).pipe(client);
      });
    } catch {
      client.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
    }
  });
  server.on('connection', (socket) => {
    open.add(socket);
    socket.on('close', () => open.delete(socket));
  });
  await new Promise<void>((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    close: () => {
      server.close();
      for (const socket of open) socket.destroy();
    },
  };
}
