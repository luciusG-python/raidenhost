require('dotenv').config({ path: ['.env.development.local', '.env'] });
const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs');
const path = require('node:path');
const file = process.env.DATABASE_PATH || './data/raiden.sqlite';
if (!fs.existsSync(path.resolve(file))) throw new Error('Start the server once to create the database before seeding.');
const db = new DatabaseSync(file);
db.exec('PRAGMA foreign_keys=ON');
if (db.prepare('SELECT id FROM categories WHERE name=?').get('GAME HOSTING')) throw new Error('GAME HOSTING already exists; skipping seed.');
db.exec('BEGIN');
try {
  const category = Number(db.prepare('INSERT INTO categories(name,description,sort_order) VALUES (?,?,?)').run('GAME HOSTING','Example monitors — update targets and unpause to start monitoring.',0).lastInsertRowid);
  const insert = db.prepare('INSERT INTO services(category_id,name,type,target,port,paused,sort_order) VALUES (?,?,?,?,?,1,?)');
  insert.run(category,'Panel','http','https://example.com',null,0);
  insert.run(category,'Node-1','ping','192.0.2.1',null,1);
  insert.run(category,'Node-2','ping','192.0.2.2',null,2);
  insert.run(category,'Node-3','tcp','192.0.2.3',8080,3);
  db.exec('COMMIT');
  console.log('Added paused example monitors. Replace their targets before enabling them.');
} catch (error) { db.exec('ROLLBACK'); throw error; }
