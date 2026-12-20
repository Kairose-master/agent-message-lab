import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { Lab } from './runtime.mjs'

// No external network access, arbitrary files, account data or live bot hooks.
export function createLabServer(){
  const page=readFileSync(new URL('../build/Agent-Message-Lab.html',import.meta.url),'utf8')
  const sessions=new Map()
  const forget=id=>{sessions.get(id)?.lab.destroy();sessions.delete(id)}
  const sweep=()=>{for (const [id,s] of sessions)if(Date.now()-s.last>1800000)forget(id)}
  const timer=setInterval(sweep,60000).unref()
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
    if(req.url!=='/api'||req.method!=='POST')return reply(404,{error:'not found'})
    if(req.headers.origin!=='http://'+host||req.headers['content-type']!=='application/json')return reply(403,{error:'origin or type'})
    try{
      let raw=''
      req.setEncoding('utf8')
      for await(const part of req){raw+=part;if(raw.length>12000)return reply(413,{error:'too large'})}
      const input=JSON.parse(raw),id=req.headers['x-lab-session']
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
