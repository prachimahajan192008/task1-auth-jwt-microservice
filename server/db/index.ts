import fs from 'node:fs';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {runMigrations} from './migrations.ts';

export function createDatabase(dbPath: string): {
  db: DatabaseSync;
  appliedMigrations: string[];
} {
  if (dbPath !== ':memory:') {
    const parentDir = path.dirname(dbPath);
    fs.mkdirSync(parentDir, {recursive: true});
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');

  const appliedMigrations = runMigrations(db);
  return {db, appliedMigrations};
}
