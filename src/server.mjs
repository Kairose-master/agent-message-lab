import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { Lab } from './runtime.mjs'
import {
  DEFAULT_OLLAMA_HOST,
  DEFAULT_GROQ_MODEL,
  GroqQuotaError,
  listOllamaModels,
  runLiveJointExperiment,
  runLiveSummaryExperiment,
  runLiveHandoffExperiment
} from './llm.mjs'

// Loopback-only lab server. Local Ollama is checked first; optional Groq runs
// only when GROQ_API_KEY is explicitly configured and requested via /api/llm-run.
export function createLabServer({ fetchImpl } = {}){
  const page=readFileSync(new URL('../build/Agent-Message-Lab.html',import.meta.url),'utf8')
  const sessions=new Map()
  const forget=id=>{sessions.get(id)?.lab.destroy();sessions.delete(id)}
  const sweep=()=>{for (const [id,s] of sessions)if(Date.now()-s.last>1800000)forget(id)}
  const timer=setInterval(sweep,60000).unref()
  const llmStatus=async()=>{
    const ollama=await listOllamaModels({host:DEFAULT_OLLAMA_HOST,fetchImpl,timeoutMs:800})
    const groqAvailable=Boolean(process.env.GROQ_API_KEY)
    const defaultProvider=ollama.available?'ollama':groqAvailable?'groq':null
    return {
      available:Boolean(defaultProvider),
      defaultProvider,
      ollama:{available:ollama.available,host:ollama.host,models:ollama.models,defaultModel:ollama.defaultModel},
      groq:{available:groqAvailable,model:DEFAULT_GROQ_MODEL},
      scenarios:['pool','summary','handoff']
    }
  }
  const server=createServer(async(req,res)=>{
    const host='127.0.0.1:'+server.address().port
    const reply=(status,data)=>{
      res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'})
      res.end(JSON.stringify(data))
    }
    res.setHeader('Cache-Control','no-store')
    res.setHeader('Content-Security-Policy',"default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
    res.setHeader('X-Content-Type-Options','nosniff')
    res.setHeader('Referrer-Policy','no-referrer')
    if(req.headers.host!==host)return reply(403,{error:'Use the exact loopback address'})
    if(req.method==='GET'&&req.url==='/'){
      res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'})
      return res.end(page)
    }
    if(req.method==='GET'&&req.url==='/api/llm-status'){
      return reply(200,await llmStatus())
    }
    if(req.method!=='POST'||(req.url!=='/api'&&req.url!=='/api/llm-run'))return reply(404,{error:'not found'})
    if(req.headers.origin!=='http://'+host||req.headers['content-type']!=='application/json')return reply(403,{error:'origin or type'})
    try{
      let raw=''
      req.setEncoding('utf8')
      for await(const part of req){raw+=part;if(raw.length>12000)return reply(413,{error:'too large'})}
      const input=JSON.parse(raw),id=req.headers['x-lab-session']
      if(req.url==='/api/llm-run'){
        sweep()
        if(!sessions.has(id))return reply(401,{error:'세션이 만료됐습니다. 페이지를 새로 고치세요.'})
        const status=await llmStatus()
        const provider=input.provider||status.defaultProvider
        if(!provider)return reply(503,{error:'로컬 Ollama(127.0.0.1:11434)가 실행 중이 아니며 GROQ_API_KEY도 설정되지 않았습니다.'})
        if(provider==='ollama'&&!status.ollama.available)return reply(503,{error:'로컬 Ollama 서버를 찾을 수 없거나 설치된 모델이 없습니다.'})
        if(provider==='groq'&&!status.groq.available)return reply(503,{error:'GROQ_API_KEY가 설정되지 않았습니다.'})
        sessions.get(id).last=Date.now()
        const model=input.model||(provider==='ollama'?status.ollama.defaultModel:DEFAULT_GROQ_MODEL)
        try{
          if(input.scenario==='pool'){
            const out=await runLiveJointExperiment({
              world:Number(input.world??1),
              mode:input.mode||'shared',
              provider,
              model,
              fetchImpl
            })
            return reply(200,out)
          }
          if(input.scenario==='summary'){
            const out=await runLiveSummaryExperiment({
              caseIndex:Number(input.caseIndex??0),
              mode:input.mode||'join',
              provider,
              model,
              fetchImpl
            })
            return reply(200,out)
          }
          if(input.scenario==='handoff'){
            const out=await runLiveHandoffExperiment({
              promptText:typeof input.text==='string'&&input.text.trim()?input.text.slice(0,600):undefined,
              from:input.from||'nova',
              mode:input.mode||'auto',
              provider,
              model,
              fetchImpl
            })
            return reply(200,out)
          }
          return reply(400,{error:'지원하지 않는 실 LLM 시나리오입니다.'})
        }catch(err){
          if(err instanceof GroqQuotaError){
            return reply(429,{
              error:err.message,
              quotaExhausted:true,
              retryAfter:err.retryAfter,
              remainingRequests:err.remainingRequests,
              remainingTokens:err.remainingTokens
            })
          }
          return reply(502,{error:err?.message||'LLM 호출에 실패했습니다.'})
        }
      }
      if(input.action==='new'){
        if(sessions.has(id))forget(id)
        sweep()
        if(sessions.size>=20)return reply(429,{error:'실행 중인 세션이 많습니다.'})
        const session=randomBytes(24).toString('hex'),lab=new Lab()
        sessions.set(session,{lab,last:Date.now()})
        return reply(200,{session,peers:lab.peers()})
      }
      sweep()
      if(!sessions.has(id))return reply(401,{error:'세션이 만료됐습니다. 페이지를 새로 고치세요.'})
      const record=sessions.get(id);record.last=Date.now()
      if(input.action==='close'){forget(id);return reply(200,{closed:true})}
      return reply(200,record.lab.process(input))
    }catch{return reply(400,{error:'요청을 처리하지 못했습니다. 입력과 피어 상태를 확인하세요.'})}
  })
  server.on('close',()=>{clearInterval(timer);for(const id of sessions.keys())forget(id)})
  return server
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const port=Number(process.env.PORT||4173)
  const server=createLabServer()
  server.listen(port,'127.0.0.1',()=>console.log('Agent Message Lab  http://127.0.0.1:'+server.address().port))
  for(const event of ['SIGINT','SIGTERM'])process.once(event,()=>server.close())
}
