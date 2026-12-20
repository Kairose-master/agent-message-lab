// Independent recreation of the two counts in the predecessor paper.
// Rows label three yes/no shipping windows. No private data or network.
import { strict as assert } from 'node:assert'
import { pathToFileURL } from 'node:url'
const pop=n=>n.toString(2).split('1').length-1
const choose=(n,k)=>k?choose(n-1,k-1)*n/k:1
const windows=[0,1,2,3,4,5,6,7]
const split=[0,1].map(s=>windows.filter(w=>pop(w)%2===s))
const signature=(rows,views)=>rows.map(w=>views.map(v=>(v>>w)&1).join('')).sort().join('|')
const valid=views=>signature(split[0],views)===signature(split[1],views)

export function binaryTables(){
  const functions=Array.from({length:256},(_,i)=>i).filter(v=>valid([v]))
  const paired=functions.map(a=>functions.map(b=>valid([a,b])))
  let triples=0,pairPass=0,jointPass=0,layouts=0,localOnly=0,twoOnly=0
  for(let i=0;i<functions.length;i++)for(let j=i+1;j<functions.length;j++)for(let k=j+1;k<functions.length;k++){
    const a=functions[i],b=functions[j],c=functions[k]
    const v=[true,true,true,paired[i][j],true,paired[i][k],paired[j][k],valid([a,b,c])]
    ++triples
    pairPass+=v[3]&&v[5]&&v[6]
    jointPass+=v[7]
    for(const one of [1,2,4]){
      ++layouts
      const two=7^one
      let safe=true
      for(let union=1;union<=7;union++){
        if(v[union&one]&&v[union&two]&&!v[union])safe=false
      }
      localOnly+=safe
      twoOnly+=[3,5,6].every(pair=>!(pair&one)||v[pair])
    }
  }
  const misses=2*24*24/6
  const adjacent=[0,1,2,3,4].map(k=>choose(2*k,k)*choose(8-2*k,4-k)-1)
  const predicted=adjacent.reduce((s,n,k)=>s+choose(4,k)**2*choose(n,2),0)
  assert.equal(triples,choose(70,3))
  assert.equal(pairPass-jointPass,misses)
  assert.equal(twoOnly,predicted)
  assert.equal(localOnly,predicted-3*misses)
  return {functions:functions.length,triples,pairPass,jointPass,tripleMisses:pairPass-jointPass,
    layouts,allowed:localOnly,unsafe:layouts-localOnly,twoOnly,layoutMisses:twoOnly-localOnly}
}

// Compare three equivalent tests on every nonempty downward-closed
// family on a labeled ground set of four candidates. Isolated forbidden
// singletons are allowed. We can delete those vertices without changing feasibility.
export function equivalence(){
  let families=0, partitions=0,independent=0,disagreements=0
  for(let f=1;f<65536;f+=2){
    const allowed=mask=>Boolean(f&(1<<mask))
    const vals=Array.from({length:16},(_,i)=>i)
    const parents=m=>[1,2,4,8].filter(b=>b&m).map(b=>m^b)
    if(vals.some(m=>allowed(m)&&!parents(m).every(allowed)))continue
    families++
    const edges=vals.filter(m=>!allowed(m)&&parents(m).every(allowed))
    for(let a=1;a<=7;a++){
      const b=15^a
      const direct=vals.filter(x=>(x&a)===x&&allowed(x)).every(x=>
        vals.filter(y=>(y&b)===y&&allowed(y)).every(y=>allowed(x|y)))
      const join=vals.every(x=>allowed(x)===(allowed(x&a)&&allowed(x&b)))
      const edgeCriterion=edges.every(e=>!(e&a)||!(e&b))
      partitions++
      independent+=direct
      disagreements+=direct!==join||join!==edgeCriterion
    }
  }
  assert.equal(families,167)
  assert.equal(partitions,1169)
  assert.equal(disagreements,0)
  return {families,partitions,independent,disagreements}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)
  console.log(JSON.stringify({binaryTables:binaryTables(),equivalence:equivalence()},null,2))
