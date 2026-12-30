import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
const migration=readFileSync(new URL('../migrations/003_open_approval_index.sql',import.meta.url),'utf8');
const schema=readFileSync(new URL('../schema.sql',import.meta.url),'utf8');
const now=1800000000000;
const sweep=`UPDATE approvals SET state=CASE WHEN expires_at<=? THEN 'expired' ELSE 'denied' END
    WHERE state IN ('pending','approved','ready') AND (expires_at<=? OR (trust_session_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM trusted_sessions ts WHERE ts.id=approvals.trust_session_id AND ts.client=approvals.client AND ts.target_id=approvals.target_id AND ts.target_json=approvals.target_json AND ts.revoked_at IS NULL AND ts.expires_at>?)))`;
test('open-only index prevents approval history from dominating the expiry sweep',()=>{
 const db=new DatabaseSync(':memory:');try{
  db.exec(schema);db.exec('DROP INDEX approvals_open_expiration');
  const insert=db.prepare('INSERT INTO approvals(id,client,request_key,target_id,target_json,command,cwd,timeout,state,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)');
  const add=(id,state,expiry)=>insert.run(id,'client',id,'op','{}','printf proof','/tmp',10,state,now-100,expiry);
  db.exec('BEGIN');for(let i=0;i<10000;i++)add(String(i),'succeeded',now-1);db.exec('COMMIT');
  for(const [id,state,expiry] of [['past','pending',now-1],['future','ready',now+1000],['revoked','approved',now+1000],['valid','approved',now+1000],['claimed','claimed',now-1]])add(id,state,expiry);
  const trust=db.prepare('INSERT INTO trusted_sessions(id,grant_request_id,client,target_id,target_json,owner_sub,created_at,expires_at,revoked_at) VALUES (?,?,?,?,?,?,?,?,?)');
  for(const [id,revoked] of [['revoked',now-1],['valid',null]]){trust.run(id,id,'client','op','{}','owner',now-100,now+2000,revoked);db.prepare('UPDATE approvals SET trust_session_id=? WHERE id=?').run(id,id);}
  assert.match(db.prepare('EXPLAIN QUERY PLAN '+sweep).all(now,now,now).map(x=>x.detail).join(' '),/SCAN approvals/);
  db.exec(migration);db.exec(migration);
  assert.match(db.prepare('EXPLAIN QUERY PLAN '+sweep).all(now,now,now).map(x=>x.detail).join(' '),/SEARCH approvals USING INDEX approvals_open_expiration/);
  db.prepare(sweep).run(now,now,now);
  const states=Object.fromEntries(db.prepare("SELECT id,state FROM approvals WHERE id IN ('past','future','revoked','valid','claimed')").all().map(x=>[x.id,x.state]));
  assert.deepEqual(states,{past:'expired',future:'ready',revoked:'denied',valid:'approved',claimed:'claimed'});
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM approvals WHERE state='succeeded'").get().count,10000);
 }finally{db.close();}
});
