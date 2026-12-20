import { Lab, verifyReceipts } from '../src/runtime.mjs'
import { variants } from '../src/engine.mjs'
const lab=new Lab()
try{
  for(const [scenario,options] of Object.entries(variants)){
    for(const [mode] of options){
      const {events}=lab.process({action:'run',scenario,mode})
      console.log([scenario,mode,events.map(e=>e.code).join(' → ')].join('\t'))
    }
  }
  const log=lab.audit()
  console.log('Receipts',log.records.length,'verified',verifyReceipts(log))
}finally{lab.destroy()}
