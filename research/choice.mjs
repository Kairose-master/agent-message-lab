// Finite, balanced binary secret. A bit in mask chooses the left sender.
// For 4 states the secret is equality, for 8 states it is parity.
// Both experiments have equally frequent secret classes.
export function choiceProfile(n,left,right,mask) {
  const visible=[0,0,0,0],hidden=[0,0],origins=[0,0]
  const z=[0,0,0,0]
  const table=[]
  for(let w=0;w<n;w++){
    const x=(left>>w)&1,y=(right>>w)&1
    const s=n===4?Number(x===y):w.toString(2).split('1').length%2
    const side=(mask>>w)&1?0:1
    const value=side===0?x:y
    const sign=s===0?1:-1
    visible[2*side+value]+=sign
    hidden[value]+=sign
    origins[side]+=sign
    if(side===0){z[x]+=sign;z[2+y]-=sign}
    if(n===4)table.push({w,x,y,s,side,value})
  }
  const zero=a=>a.every(x=>x===0)
  return {tagged:zero(visible),untagged:zero(hidden),source:zero(origins),circulation:zero(z),table}
}

export const twoWindows=mask=>choiceProfile(4,12,10,mask)
