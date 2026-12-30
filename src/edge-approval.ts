import { randomUUID, createHash } from 'node:crypto';
import { z } from 'zod';
const targetSchema=z.object({id:z.string(),node:z.string(),mode:z.enum(['operator','root']),uid:z.number().int(),label:z.string()});
const statusSchema=z.object({id:z.string().uuid(),status:z.enum(['pending','approved','ready','denied','claimed','succeeded','failed','expired']),target:targetSchema,created_at:z.number(),expires_at:z.number(),output:z.string().nullable(),exit_code:z.number().nullable(),phase:z.string().optional(),outcome_unknown:z.boolean().optional(),claimed_at:z.number().nullable().optional()});
const digest=(value:string)=>createHash('sha256').update(value).digest('hex');
export class EdgeApproval {
  constructor(readonly origin:string,private readonly token:string,private readonly defaultTarget:string,private readonly fetcher:typeof fetch=fetch) {}
  get ownerURL():string{return this.origin+'/owner';}
  private async call(path:string,body?:object):Promise<unknown>{
    const response=await this.fetcher(this.origin+path,{method:body?'POST':'GET',redirect:'error',headers:{Authorization:'Bearer '+this.token,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(10000)});
    if(!response.ok)throw new Error('Independent approval authority rejected the request or is unavailable');
    return response.json();
  }
  private status(value:unknown){
    const job=statusSchema.parse(value);
    return {...job,status:job.status==='ready'||job.status==='claimed'?'running':job.status,approval_url:this.ownerURL};
  }
  async targets(){return z.object({targets:z.array(targetSchema)}).parse(await this.call('/api/targets')).targets;}
  async request(client:string,targetId:string|undefined,command:string,cwd:string,timeout:number,key?:string){
    const target=targetId??this.defaultTarget;
    const selected=(await this.targets()).find(t=>t.id===target);
    if(!selected||(!targetId&&selected.mode!=='operator'))throw new Error('Select an explicitly configured execution target; root cannot be the implicit default');
    return this.status(await this.call('/api/requests',{client:digest(client),request_key:key?digest(key):randomUUID(),target_id:target,command,cwd,timeout}));
  }
  async execute(client:string,id:string){return this.status(await this.call('/api/requests/'+id+'/execute',{client:digest(client)}));}
  async get(client:string,id:string){return this.status(await this.call('/api/requests/'+id+'?client='+digest(client)));}
  async revoke(client:string){z.object({ok:z.literal(true)}).parse(await this.call('/api/clients/revoke',{client:digest(client)}));}
}
