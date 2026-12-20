import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { once } from 'node:events'
import { Lab, verifyReceipts, grants } from '../src/runtime.mjs'
import { evaluate, eventsFor, flag, initialPeers, route, variants, handoffSample, toolSample, roomExport } from '../src/engine.mjs'
import { createLabServer } from '../src/server.mjs'
import { binaryTables, equivalence } from '../research/reproduce.mjs'

const peers=initialPeers()
const withLab=(name,fn)=>test(name,()=>{const lab=new Lab();try{fn(lab)}finally{lab.destroy()}})
const codes=es=>es.map(e=>e.code)
const events=(scenario,mode,world=1)=>eventsFor({scenario,mode,world},peers,null)

test('disclosure schedules do not depend on the realized secret row',()=>{
  for(const [s,n] of [['pool',2],['pending',2],['triple',3]])for(const [mode] of variants[s]){
    const schedule=codes(events(s,mode,0))
    for(let w=0;w<2**n;w++)assert.deepEqual(codes(events(s,mode,w)),schedule)
  }
  assert.throws(()=>evaluate(2,'split',peers,4))
  assert.throws(()=>evaluate(2,'pair',peers))
})
test('independent journals undercount the pooled posterior',()=>{
  const a=events('pool','shared')[1],b=events('pool','split')[1]
  assert.deepEqual([a.local,a.after,a.ok],[1,.5,false])
  assert.deepEqual([b.local,b.after,flag(b)],[.5,1,'leak'])
  assert.deepEqual(codes(events('pool','offline')),['OFFLINE_SCOPE','SAFE'])
})
test('the joint posterior exceeds every pair bound on parity',()=>{
  const e=events('triple','pair')[2]
  assert.deepEqual([e.before,e.local,e.risk,e.after],[.5,.5,1,1])
  assert.equal(events('triple','shared')[2].after,.5)
})
test('ambiguous delivery keeps a possible observation',()=>{
  assert.deepEqual(codes(events('pending','reserve')),['ACK_MISSING','JOINT_LIMIT'])
  assert.deepEqual(codes(events('pending','refund')),['ACK_MISSING','UNSAFE_UNION'])
})
test('same short text, different confidentiality label',()=>{
  const a=events('summary','join')[1],b=events('summary','writer')[1]
  assert.equal(a.text,b.text)
  assert.equal(a.labels.length,2)
  assert.deepEqual([flag(a),flag(b)],['deny','leak'])
})
test('real room parser, mention exclusions, coordinator, manual and final',()=>{
  const post=(text,mode='auto')=>route(text,'nova',mode,peers)
  const e=post(handoffSample)
  assert.deepEqual(e.targets,['echo'])
  assert.ok(e.promptSizes[0]>0)
  assert.deepEqual(post('@Echo @Lumi 일정').targets,['echo','lumi'])
  assert.deepEqual(post('`@Lumi` @Echo').targets,['echo'])
  assert.deepEqual(post(handoffSample,'coordinator').targets,['atlas'])
  assert.deepEqual(post(handoffSample,'manual').targets,[])
  assert.equal(post('[FINAL] done').text,'done')
  assert.match(roomExport([e]),/Nova/)
  assert.throws(()=>post(''))
})
test('tool grammar parses requests without executing tools',()=>{
  assert.equal(route(toolSample,'nova','auto',peers).code,'TOOL_BLOCKED')
  assert.equal(route('[TOOL] {}','nova','auto',peers).code,'BAD_TOOL')
})
withLab('BotArk invitation replay guard and revocation',lab=>{
  assert.equal(new Set(lab.peers().map(p=>p.peerId)).size,4)
  assert.ok(lab.peers().every(p=>p.status==='paired'))
  assert.equal(lab.process({action:'probe',id:'nova'}).result,'INVITE_REPLAY')
  lab.process({action:'revoke',id:'echo'})
  assert.equal(lab.peers()[1].status,'revoked')
  assert.equal(lab.process({action:'run',scenario:'handoff',mode:'auto',text:'@Echo @Lumi 확인'}).events[0].code,'PEER_REVOKED')
  assert.equal(lab.process({action:'run',scenario:'pool',mode:'shared'}).events[1].code,'PEER_REVOKED')
})
withLab('approval matrix matches file preview, native runtime signs',lab=>{
  for(const [mode] of variants.approval){
    const actual=lab.process({action:'run',scenario:'approval',mode}).events
    assert.ok(actual.every(e=>e.signed))
    assert.deepEqual(codes(actual),codes(events('approval',mode)))
  }
})
withLab('one-use approval binds session, body, peer, slot, epoch and time',lab=>{
  const d={sender:'nova',recipient:'atlas',body:'test',slot:'7',epoch:2}
  const t=lab.gate.issue(d,100)
  const other=grants('other',lab.authority,id=>lab.identities.get(id).peerId)
  assert.equal(other.redeem(t,d,101),'MISMATCH')
  for(const patch of [{slot:'8'},{sender:'lumi'},{recipient:'echo'},{body:'other'}])
    assert.equal(lab.gate.redeem(t,{...d,...patch},101),'MISMATCH')
  assert.equal(lab.gate.redeem({...t,expires:200},d,101),'INVALID')
  assert.equal(lab.gate.redeem(t,d,99),'EXPIRED')
  assert.equal(lab.gate.redeem(t,d,60100),'EXPIRED')
  assert.equal(lab.gate.redeem(t,{...d,epoch:3},101),'STALE')
  assert.equal(lab.gate.redeem(t,d,101),'ADMITTED')
  assert.equal(lab.gate.redeem(t,d,102),'REPLAY')
})
withLab('receipts omit message text and detect changes against a fixed head',lab=>{
  lab.process({action:'run',scenario:'handoff',mode:'auto',text:'@Echo never-store-this'})
  lab.process({action:'run',scenario:'pending',mode:'reserve'})
  assert.equal(verifyReceipts(lab.audit()),true)
  assert.doesNotMatch(JSON.stringify(lab.audit()),/never-store-this|출하/)
  for(const mutate of [o=>o.records.pop(),o=>o.records.reverse(),o=>o.records[0].code='changed',
    o=>o.records[0].extra='extra',o=>o.head='0'.repeat(64),o=>o.records[1].prev='0'.repeat(64)]){
    const log=lab.audit()
    mutate(log)
    assert.equal(verifyReceipts(log),false)
  }
  const prefix=lab.audit()
  prefix.records.pop()
  prefix.head=prefix.records.at(-1).id
  assert.equal(verifyReceipts(prefix),true,'a valid prefix needs an external anchor to distinguish it')
})
test('isolated peer stores are cleaned on shutdown',()=>{
  const a=new Lab(),b=new Lab()
  try{
    assert.notEqual(a.directory,b.directory)
    assert.notEqual(a.peers()[0].peerId,b.peers()[0].peerId)
  }finally{a.destroy();b.destroy()}
  assert.equal(existsSync(a.directory),false)
})
test('loopback API checks origin, type and session, supports close',async()=>{
  const server=createLabServer()
  server.listen(0,'127.0.0.1')
  await once(server,'listening')
  const url='http://127.0.0.1:'+server.address().port
  const req=(action,session='',origin=url,type='application/json')=>fetch(url+'/api',{method:'POST',
    body:JSON.stringify({action,scenario:'pool',mode:'shared'}),headers:{origin,'content-type':type,'x-lab-session':session}})
  try{
    assert.match(await (await fetch(url)).text(),/Agent Message Lab/)
    assert.equal((await req('new','','https://example.test')).status,403)
    assert.equal((await req('new','',url,'text/plain')).status,403)
    assert.equal((await req('run')).status,401)
    const {session}=await (await req('new')).json()
    assert.equal((await (await req('run',session)).json()).events[1].code,'JOINT_LIMIT')
    assert.equal((await (await req('audit',session)).json()).verified,true)
    assert.equal((await req('close',session)).status,200)
    assert.equal((await req('run',session)).status,401)
  }finally{server.close()}
})
test('independent counts and join equivalence reproduce the research data',()=>{
  const out=JSON.parse(readFileSync(new URL('../research/reproduction.json',import.meta.url),'utf8'))
  assert.deepEqual({binaryTables:binaryTables(),equivalence:equivalence()},out)
})

import { choiceProfile } from '../research/choice.mjs'
import { compareSelection } from '../research/selection.mjs'
test('changing only the sender can violate the joint disclosure rule',()=>{
  const r=choiceProfile(8,240,204,189)
  assert.deepEqual([r.tagged,r.untagged,r.source,r.circulation],[false,true,true,false])
  assert.equal((189&240)|((255^189)&204),240)
})
test('tagged selection and an independent histogram calculation agree',()=>{
  const out=JSON.parse(readFileSync(new URL('../research/selection.json',import.meta.url),'utf8'))
  assert.deepEqual(compareSelection(),out)
})

import { twoWindows } from '../research/choice.mjs'
test('four-world specialization of the Rattle sketch, truth table only',()=>{
  for(let i=0;i<16;i++)assert.equal(twoWindows(i).tagged,i===0||i===15)
})
