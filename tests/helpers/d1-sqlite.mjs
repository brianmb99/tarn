// In-process D1 for unit tests, backed by real SQLite (node:sqlite) with
// every migration in api/migrations applied. Unlike SQL-matching stubs, it
// gives D1's actual semantics: constraints, RETURNING, json_each, and
// db.batch() as a single transaction (rolled back on any error).
//
// Covers the D1 surface the worker uses: prepare().bind().first/all/run,
// first(column), batch(), exec().

import { DatabaseSync } from 'node:sqlite';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const MIGRATIONS_DIR = fileURLToPath(new URL('../../api/migrations/', import.meta.url));

class BoundStatement {
  constructor(d1, sql, args = []) {
    this._d1 = d1;
    this._sql = sql;
    this._args = args;
  }

  bind(...args) {
    return new BoundStatement(this._d1, this._sql, args.map(a => (a === undefined ? null : a)));
  }

  _stmt() {
    return this._d1._db.prepare(this._sql);
  }

  _exec() {
    const stmt = this._stmt();
    if (stmt.columns().length > 0) {
      const rows = stmt.all(...this._args).map(r => ({ ...r }));
      const { c } = this._d1._db.prepare('SELECT changes() AS c').get();
      return { results: rows, success: true, meta: { changes: c } };
    }
    const r = stmt.run(...this._args);
    return {
      results: [],
      success: true,
      meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) },
    };
  }

  async first(column) {
    const row = this._exec().results[0] ?? null;
    if (row && column !== undefined) return row[column] ?? null;
    return row;
  }

  async all() {
    return this._exec();
  }

  async run() {
    return this._exec();
  }
}

export class SqliteD1 {
  constructor() {
    this._db = new DatabaseSync(':memory:');
    for (const file of readdirSync(MIGRATIONS_DIR).filter(f => f.endsWith('.sql')).sort()) {
      this._db.exec(readFileSync(join(MIGRATIONS_DIR, file), 'utf8'));
    }
  }

  prepare(sql) {
    return new BoundStatement(this, sql);
  }

  async batch(statements) {
    this._db.exec('BEGIN');
    try {
      const results = statements.map(s => s._exec());
      this._db.exec('COMMIT');
      return results;
    } catch (err) {
      this._db.exec('ROLLBACK');
      throw err;
    }
  }

  async exec(sql) {
    this._db.exec(sql);
    return { count: 1 };
  }

  /** Synchronous escape hatch for test setup/assertions. */
  sql(sql, ...args) {
    const stmt = this._db.prepare(sql);
    return stmt.columns().length > 0 ? stmt.all(...args).map(r => ({ ...r })) : stmt.run(...args);
  }
}

export class MemoryKV {
  constructor() {
    this._m = new Map();
  }
  async get(key) {
    return this._m.has(key) ? this._m.get(key) : null;
  }
  async put(key, value) {
    this._m.set(key, String(value));
  }
  async delete(key) {
    this._m.delete(key);
  }
}
