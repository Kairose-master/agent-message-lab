import { strict as assert } from 'node:assert'
import { pathToFileURL } from 'node:url'
import { choiceProfile, twoWindows } from './choice.mjs'
import { histogramCheck } from './histogram.mjs'

export function compareSelection(){
  const safe=[]
  for(let f=0;f<256;f++){
    const sum=[0,0]
    for(let w=0;w<8;w++){
      const bit=(f>>w)&1
      sum[bit]+=[0,3,5,6].includes(w)?1:-1
    }
    if(sum.every(v=>v===0))safe.push(f)
  }
  assert.equal(safe.length,70)
  function counters(){return {cases:0,tagged:0,untagged:0,source:0,hiddenOnly:0,marginalsOnly:0,disagree:0}}
  function add(counts,r){
    counts.cases++
    for(const k of ['tagged','untagged','source'])counts[k]+=r[k]
    counts.hiddenOnly+=r.untagged&&!r.tagged
    counts.marginalsOnly+=r.source&&r.untagged&&!r.tagged
    counts.disagree+=r.circulation!==r.tagged
    assert(!r.tagged||r.untagged&&r.source)
  }
  let identicalBody=0, jointSafeIdenticalBody=0, jointSafePairs=0
  const four=counters(),eight=counters()
  for(let mask=0;mask<16;mask++)add(four,twoWindows(mask))
  for(let i=0;i<safe.length;i++)for(let j=i+1;j<safe.length;j++){
    const a=safe[i],b=safe[j],pairSafe=safe.includes(a&b)
    jointSafePairs+=pairSafe
    for(let mask=0;mask<256;mask++){
      const r=choiceProfile(8,a,b,mask)
      add(eight,r)
      const output=(mask&a)|((255^mask)&b)
      if((output===a||output===b)&&r.source&&!r.tagged){
        identicalBody++
        jointSafeIdenticalBody+=pairSafe
      }
    }
  }
  assert.equal(four.disagree+eight.disagree,0)
  assert.equal(four.tagged,2)
  assert.equal(four.untagged,8)
  assert.equal(eight.cases,70*69/2*256)
  const histogram=histogramCheck()
  assert.equal(histogram.unorderedDistinct,eight.marginalsOnly)
  assert.equal(histogram.sameBody,identicalBody)
  assert.equal(histogram.jointSameBody,jointSafeIdenticalBody)
  return {four,eight,identicalBody,jointSafePairs,jointSafeIdenticalBody,histogram}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)
  console.log(JSON.stringify(compareSelection(),null,2))
