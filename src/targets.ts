import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { posix } from 'node:path';
import { z } from 'zod';

const absolute = z.string().min(1).max(4096).refine(p => p.startsWith('/') && !/[\x00-\x1f\x7f]/.test(p) && posix.normalize(p) === p && (p==='/' || !p.endsWith('/')), 'Use a normalised absolute path');
const targetId = z.string().regex(/^[a-z][a-z0-9-]{0,47}$/);
const remoteSchema = z.object({
  id: targetId.refine(id => id !== 'local'),
  mode: z.enum(['operator','root']),
  host: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$/),
  port: z.number().int().min(1).max(65535).default(22),
  user: z.string().regex(/^[a-z_][a-z0-9_-]{0,31}$/),
  uid: z.number().int().min(0).max(2147483647),
  identityFile: absolute,
  knownHostsFile: absolute,
}).strict().refine(t => t.mode === 'root' ? t.uid === 0 && t.user === 'root' : t.uid !== 0 && t.user !== 'root', 'Target access level must match account identity');
type Remote = z.infer<typeof remoteSchema>;
export type ExecutionTarget = { id:string; mode:'local'|'operator'|'root'; fingerprint:string; label:string };
export const LOCAL_TARGET: ExecutionTarget = {id:'local',mode:'local',fingerprint:'local-v1',label:'Local service account'};
const digest = (v:string|Buffer) => createHash('sha256').update(v).digest('hex');
const quote = (value:string) => "'" + value.replaceAll("'", "'\\''") + "'";
export function remoteDirectory(path:string):string { return absolute.parse(path); }

// Broker-owned configuration. Shell requests cannot select an arbitrary SSH destination
// or credentials. Local shell is unavailable on any configured broker.
export class Targets {
  private readonly remotes = new Map<string,{remote:Remote; target:ExecutionTarget}>();
  constructor(entries:unknown = []) {
    for (const remote of z.array(remoteSchema).max(32).parse(entries)) {
      if (this.remotes.has(remote.id)) throw new Error('Duplicate execution target');
      const fingerprint=this.fingerprint(remote);
      this.remotes.set(remote.id,{remote,target:{id:remote.id,mode:remote.mode,fingerprint,label:remote.user+'@'+remote.host+':'+remote.port}});
    }
  }
  static fromFile(path:string):Targets {
    return path ? new Targets(z.array(remoteSchema).min(1).parse(JSON.parse(readFileSync(path,'utf8')))) : new Targets();
  }
  private fingerprint(remote:Remote):string {
    // Bind to both identity and pinned host material; a changed file invalidates approvals.
    return digest(JSON.stringify([remote,digest(readFileSync(remote.identityFile)),digest(readFileSync(remote.knownHostsFile))]));
  }
  list():ExecutionTarget[] {
    return this.remotes.size ? Array.from(this.remotes.values(), x=>({...x.target})) : [{...LOCAL_TARGET}];
  }
  get(id:string):ExecutionTarget {
    if (id==='local' && !this.remotes.size) return LOCAL_TARGET;
    const entry=this.remotes.get(id);
    if (!entry || this.fingerprint(entry.remote)!==entry.target.fingerprint) throw new Error('Execution target unavailable or changed');
    return {...entry.target};
  }
  command(target:ExecutionTarget, cwd:string, command:string, timeout:number):{file:string;args:string[]} {
    const actual=this.get(target.id);
    if (actual.fingerprint!==target.fingerprint || actual.mode!==target.mode) throw new Error('Execution target changed since approval');
    const entry=this.remotes.get(target.id);
    if (!entry) throw new Error('Remote execution target required');
    const r=entry.remote;
    // The remote identity and exact physical directory are checked again before execution.
    // The deadline is enforced remotely too; arbitrary authorised shell is not a sandbox.
    const script='set -eu; [ "$(/usr/bin/id -u)" = '+quote(String(r.uid))+' ]; cd -P -- '+quote(remoteDirectory(cwd))+'; [ "$(pwd -P)" = '+quote(cwd)+' ]; exec /usr/bin/timeout -k 5s '+quote(String(timeout)+'s')+' /bin/bash --noprofile --norc -c '+quote(command);
    return {file:'/usr/bin/ssh',args:['-F','/dev/null','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','PermitLocalCommand=no','-o','GlobalKnownHostsFile=/dev/null','-o','UserKnownHostsFile='+r.knownHostsFile,'-o','ConnectTimeout=10','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2','-i',r.identityFile,'-p',String(r.port),r.user+'@'+r.host,'/bin/bash --noprofile --norc -c '+quote(script)]};
  }
}
