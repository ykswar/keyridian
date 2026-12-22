import { readdirSync, readFileSync } from 'node:fs';
import pg from 'pg';

// bigint columns here are counters and byte sizes, well inside the safe integer range.
pg.types.setTypeParser(pg.types.builtins.INT8, Number);

export type Queryable = Pick<pg.PoolClient, 'query'>;

export class Db {
  pool: pg.Pool;

  constructor(url: string) {
    this.pool = new pg.Pool({ connectionString: url, max: 20 });
  }

  async rows<T = any>(sql: string, params: unknown[] = []): Promise<T[]> {
    return (await this.pool.query(sql, params)).rows as T[];
  }

  async one<T = any>(sql: string, params: unknown[] = []): Promise<T | undefined> {
    return (await this.rows<T>(sql, params))[0];
  }

  async tx<T>(work: (client: pg.PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await work(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  async migrate(): Promise<void> {
    const dir = new URL('../migrations/', import.meta.url);
    await this.tx(async (client) => {
      await client.query("SELECT pg_advisory_xact_lock(hashtext('keyridian.migrate'))");
      await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, at timestamptz NOT NULL DEFAULT now())');
      const done = new Set((await client.query('SELECT name FROM schema_migrations')).rows.map((r) => r.name));
      for (const name of readdirSync(dir).filter((f) => f.endsWith('.sql')).sort()) {
        if (done.has(name)) continue;
        await client.query(readFileSync(new URL(name, dir), 'utf8'));
        await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [name]);
      }
    });
  }
}
