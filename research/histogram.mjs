// Separate count over assignments to one four-world secret class.
// Each world specifies (left answer, right answer, selected sender).
// Conditioning on the counts of four bits matches all four marginals.
// Within a bin, matching one additional joint cell matches the entire 2×2 table.
export function histogramCheck(){
  function count(same,fixed=false,joint=false){
    const bins=new Map()
    for(let v=0;v<4096;v++){
      const counts=[0,0,0,0,0]
      let equal=true,bodyIsLeft=true,ab=0
      for(let w=0;w<4;w++){
        const t=(v>>(3*w))&7
        const a=t&1,b=(t>>1)&1,side=t>>2,body=side?b:a
        if(a!==b)equal=false
        if(body!==a)bodyIsLeft=false
        ab+=a*b
        const z=[a,b,side,body,side*body]
        z.forEach((n,i)=>counts[i]+=n)
      }
      if((same&&!equal)||(fixed&&!bodyIsLeft))continue
      const k=counts.pop(),key=counts.join(',')+(joint?','+ab:'')
      if(!bins.has(key))bins.set(key,[0,0,0,0,0])
      bins.get(key)[k]++
    }
    let total=0
    for(const bin of bins.values()){
      const n=bin.reduce((x,y)=>x+y,0)
      total+=n*n-bin.reduce((s,v)=>s+v*v,0)
    }
    return total
  }
  const ordered=count(false),same=count(true)
  // For a distinct pair with unchanged body, orient it by putting the
  // unique matching original function on the left. Equal pairs are removed.
  const sameBody=count(false,true)-same
  const jointSameBody=count(false,true,true)-same
  return {ordered,same,unorderedDistinct:(ordered-same)/2,sameBody,jointSameBody}
}
