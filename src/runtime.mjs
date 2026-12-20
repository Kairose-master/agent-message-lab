import { createHash, createPublicKey, randomBytes, randomUUID, sign, verify } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PeerSyncIdentity } from '../build/botark/src/main/peersync/identity.js'
import { createInvite, InviteReplayGuard } from '../build/botark/src/main/peersync/invite.js'
import { PeerStore } from '../build/botark/src/main/peersync/peer-store.js'
import { actors, eventsFor, check } from './engine.mjs'

const bytes=x=>Buffer.from(JSON.stringify(x))
const hash=x=>createHash('sha256').update(bytes(x)).digest('hex')
const recordBytes=(index,prev,run,kind,code,ok,scenario,mode)=>
  bytes(['lab-receipt/v1',index,prev,run,kind,code,ok,scenario,mode])
export function verifyReceipts({records,publicKey,head}) {
  try {
    const key=createPublicKey(publicKey)
    if(key.asymmetricKeyType!=='ed25519')return false
    let prev='0'.repeat(64)
    for(let i=0;i<records.length;i++){
      const r=records[i]
      const {index,run,kind,code,ok,scenario,mode,sig}=r
      if(Object.keys(r).sort().join(',')!=='code,id,index,kind,mode,ok,prev,run,scenario,sig')return false
      if(index!==i+1||r.prev!==prev||typeof sig!=='string')return false
      const signed=recordBytes(index,prev,run,kind,code,ok,scenario,mode)
      if(!verify(null,signed,key,Buffer.from(sig,'base64url')))return false
      prev=hash([signed.toString(),sig])
      if(prev!==r.id)return false
    }
    return head===prev
  }catch{return false}
}

// Fixed field order for a closed synthetic schema. No external token parser.
// A synthetic owner approval, not a user login or general signature service.
export function grants(session,owner,peers) {
  const spent=new Set()
  const privateKey=owner.signingKeyObject(), publicKey=createPublicKey(privateKey)
  const binding=d=>[session,owner.peerId,peers(d.sender),peers(d.recipient),d.body,d.slot,d.epoch]
  function issue(d,now){
    const nonce=randomUUID(), expires=now+60000
    const digest=hash(binding(d))
    const message=['lab-approval/v1',nonce,digest,d.epoch,now,expires]
    return {nonce,digest,epoch:d.epoch,issued:now,expires,sig:sign(null,bytes(message),privateKey)}
  }
  function redeem(t,d,now){
    const msg=['lab-approval/v1',t.nonce,t.digest,t.epoch,t.issued,t.expires]
    if(!verify(null,bytes(msg),publicKey,t.sig))return 'INVALID'
    if(now<t.issued||now>=t.expires)return 'EXPIRED'
    if(d.epoch!==t.epoch)return 'STALE'
    if(hash(binding(d))!==t.digest)return 'MISMATCH'
    if(spent.has(t.nonce))return 'REPLAY'
    spent.add(t.nonce)
    return 'ADMITTED'
  }
  return {issue,redeem}
}

export class Lab {
  constructor(){
    this.directory=mkdtempSync(join(tmpdir(),'agent-message-lab-'))
    this.identities=new Map()
    this.tokens=new Map()
    this.records=[]
    this.head='0'.repeat(64)
    this.authority=PeerSyncIdentity.generate()
    this.receiptKey=PeerSyncIdentity.generate()
    this.session=randomUUID()
    this.guard=new InviteReplayGuard({directory:this.directory})
    this.store=new PeerStore(this.directory,{replay:this.guard})
    try{
      for (const a of actors)this.pair(a)
      this.gate=grants(this.session,this.authority,id=>this.identities.get(id)?.peerId)
    } catch(e){this.destroy();throw e}
  }
  pair(a){
    const id=PeerSyncIdentity.generate()
    const keys={staticPublicKey:id.publicKey(),signingPublicKey:id.signingPublicKey()}
    const {token}=createInvite({...keys,label:a.name})
    const pending=this.store.pairFromInvite(token)
    check(pending.status==='pending'&&pending.peerId===id.peerId)
    // In-process fixture only. The identity is held by this same test host.
    const nonce=randomBytes(32), key=id.signingKeyObject()
    check(verify(null,nonce,createPublicKey(key),sign(null,nonce,key)))
    this.store.markVerified(id.peerId,keys.staticPublicKey,keys.signingPublicKey)
    this.tokens.set(a.id,token)
    this.identities.set(a.id,id)
  }
  peers(){
    return actors.map(a=>{
      const peerId=this.identities.get(a.id).peerId
      return {id:a.id,peerId,status:this.store.getPeer(peerId)?.status??'missing'}
    })
  }
  append(run,scenario,mode,e){
    const index=this.records.length+1, prev=this.head
    const {kind,code,ok}=e
    const data=recordBytes(index,prev,run,kind,code,ok,scenario,mode)
    const sig=sign(null,data,this.receiptKey.signingKeyObject()).toString('base64url')
    this.head=hash([data.toString(),sig])
    this.records.push({index,prev,run,kind,code,ok,scenario,mode,sig,id:this.head})
    return this.head.slice(0,12)
  }
  audit(){
    return {head:this.head,publicKey:createPublicKey(this.receiptKey.signingKeyObject()).export({type:'spki',format:'pem'}),records:this.records.map(r=>({...r}))}
  }
  process(req){
    check(req&&typeof req==='object')
    const {action,id}=req
    if(action==='audit'){
      const log=this.audit()
      return {...log,verified:verifyReceipts(log)}
    }
    if(action==='state')return {peers:this.peers()}
    check(this.records.length<1200,'실험 기록 한도에 도달했습니다. 새 세션을 여세요.')
    if(action==='revoke'||action==='probe'){
      check(this.identities.has(id))
      let result
      if(action==='revoke'){
        this.store.revokePeer(this.identities.get(id).peerId)
        result='PEER_REVOKED'
      }else{
        try{this.guard.consume(this.tokens.get(id)); result='UNEXPECTED_ACCEPT'}
        catch(err){result=err.code==='invite-replay'?'INVITE_REPLAY':err.code==='invite-expired'?'INVITE_EXPIRED':'INVITE_ERROR'}
      }
      this.append(randomUUID(),'peers',action,{kind:'PEER',code:result,ok:result==='UNEXPECTED_ACCEPT'})
      return {peers:this.peers(),result}
    }
    check(action==='run')
    const {scenario,mode}=req
    const events=eventsFor(req,this.peers(),this.gate)
    const run=randomUUID()
    for(const e of events)e.receipt=this.append(run,scenario,mode,e)
    return {events,run,peers:this.peers(),head:this.head}
  }
  destroy(){
    for(const peer of this.identities.values())peer.destroy()
    this.authority.destroy()
    this.receiptKey.destroy()
    this.tokens.clear()
    rmSync(this.directory,{force:true,recursive:true})
  }
}
