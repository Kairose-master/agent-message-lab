;(function(){
  const $=id=>document.getElementById(id)
  const safe=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
  const live=location.protocol==='http:'&&location.hostname==='127.0.0.1'&&location.pathname==='/'
  const state={tab:'lab',scenario:'pool',mode:'shared',world:1,peers:initialPeers(),events:[],which:0,records:[],session:'',from:'nova',msg:handoffSample,llm:{available:false,defaultProvider:null,ollama:null,groq:null,running:false,result:null,error:null}}
  const I={
    network:'M12 8V12M5 16V12H19V16 M9 3h6v5H9z M2 16h6v5H2z M16 16h6v5h-6z',
    layers:'M12 3L2 8l10 5 10-5z M2 12l10 5 10-5 M2 16l10 5 10-5',
    file:'M14 2H5v20h14V7z M14 2v6h5 M9 12h6 M9 16h4',
    route:'M3 7h14m-4-4 4 4-4 4 M21 17H7m4 4-4-4 4-4',
    lock:'M5 10h14v11H5z M8 10V7a4 4 0 1 1 8 0v3 M12 14v3',
    clock:'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M12 6v6l4 2',
    timer:'M9 2h6 M12 9v5l3 2 M20 14a8 8 0 1 1-16 0 8 8 0 0 1 16 0 M18.5 5.5l1.5 1.5',
    play:'M6 4l13 8-13 8z',down:'M5 9l7 7 7-7',prev:'M14 6l-6 6 6 6',next:'M10 6l6 6-6 6',
    shield:'M12 2l9 4v5c0 5-4 9-9 11-5-2-9-6-9-11V6z M8 12l3 3 5-6',
    check:'M4 12l5 5L20 6',x:'M6 6l12 12M18 6 6 18',download:'M12 2v13m-5-5 5 5 5-5 M4 15v5h16v-5',
    reset:'M3 5v5h5 M3 10a9 9 0 1 1 1 7',link:'M7 17L18 6M9 6h9v9',dot:'M6 12h12M12 6l6 6-6 6',
    book:'M12 6Q7 3 2 5V19Q7 17 12 20Q17 17 22 19V5Q17 3 12 6V20',info:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 11v5M12 7v.5',
    history:'M2 6v5h5 M3 10a9 9 0 1 1 2 8 M12 7v5l3 2'
  }
  const icon=(id,w=17)=>'<svg aria-hidden="true" width="'+w+'" height="'+w+'" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" fill="'+(id==='play'?'currentColor':'none')+'"><path d="'+I[id]+'"/></svg>'
  const avatar=(id,w=36)=>{
    const a=actors.findIndex(a=>a.id===id)
    const [bg,coat,ink,ear]=[
      ['#d7f8eb','#54d5ad','#11413b','#159576'],['#e0ecff','#82b8ff','#152c5e','#4485eb'],
      ['#ffefc6','#ffbc4a','#512f10','#ea8d14'],['#efe5ff','#b69bf8','#322055','#8e69df']
    ][a<0?0:a]
    return '<svg aria-hidden="true" viewBox="0 0 48 48" width="'+w+'" height="'+w+'"><rect x="0" y="0" width="48" height="48" rx="14" fill="'+bg+'"/><g fill="'+ear+'">'+[
      '<path d="M23 15V8h2v7z"/><circle cx="24" cy="8" r="3.1"/>',
      '<rect x="6" y="21" width="36" height="10" rx="4"/><path d="M16 15l-4-8 8 7 8 0 8-7-4 9z"/>',
      '<path d="M13 14l5-8 6 8 6-8 5 8v8H13z"/>',
      '<path d="M23 14V8h2v6z"/><rect x="17" y="6" width="14" height="4" rx="2"/><rect x="5" y="20" width="38" height="11" rx="4"/>'
    ][a<0?0:a]+'</g><rect x="9" y="13" width="30" height="24" rx="'+(a===1?7:10)+'" fill="'+coat+'"/><rect x="12" y="17" width="24" height="15" rx="7" fill="'+ink+'"/><g fill="'+bg+'"><rect x="17" y="21" width="4" height="7" rx="2"/><rect x="27" y="21" width="4" height="7" rx="2"/></g><path d="M19 35h10" stroke="'+ear+'" stroke-width="2" stroke-linecap="round"/></svg>'
  }
  const config=()=>scenarios.find(s=>s.id===state.scenario)
  const labelMode=()=>variants[state.scenario].find(([v])=>state.mode===v)[1]
  const current=()=>state.events[state.which]
  const pct=x=>Math.round(x*100)+'%'
  const seq=i=>String(i).padStart(2,'0')
  const badge=e=>'<span class="chip '+flag(e)+'">'+(e.code==='ACK_MISSING'?'응답 유실':flag(e)==='ok'?'허용':flag(e)==='leak'?'노출':'차단')+'</span>'
  const smallHead=(title,end='')=>'<div class="sectionhead"><h3>'+title+'</h3>'+end+'</div>'
  const opts=(arr,value)=>arr.map(([id,t])=>'<option '+(id===value?'selected ':'')+'value="'+id+'">'+safe(t)+'</option>').join('')
  const select=(id,aria,options)=>'<label class="select"><select aria-label="'+aria+'" id="'+id+'">'+options+'</select>'+icon('down',15)+'</label>'
  const link=(href,text)=>'<a rel="noreferrer noopener" target="_blank" href="'+href+'">'+text+icon('link',15)+'</a>'
  let notice, jobs=Promise.resolve()
  function toast(t){
    $('toast').textContent=t
    $('toast').className='show'
    clearTimeout(notice)
    notice=setTimeout(()=>$('toast').className='',3600)
  }
  async function api(input){
    if(live){
      const r=await fetch('/api',{method:'POST',headers:{'content-type':'application/json','x-lab-session':state.session},body:JSON.stringify(input)})
      const data=await r.json()
      if(!r.ok)throw Error(data.error)
      return data
    }
    if(input.action==='new'){state.records=[];return {session:'preview',peers:initialPeers()}}
    if(input.action==='audit')return {preview:true,records:state.records.slice()}
    const save=e=>state.records.push({index:state.records.length+1,scenario:input.scenario||'peers',mode:input.mode||input.action,kind:e.kind,code:e.code,ok:e.ok})
    if(input.action==='run'){
      const events=eventsFor(input,state.peers,null)
      events.forEach(save)
      return {events,peers:state.peers}
    }
    const result=input.action==='probe'?'INVITE_REPLAY':'PEER_REVOKED'
    if(input.action==='revoke')state.peers.find(p=>p.id===input.id).status='revoked'
    save({kind:'PEER',code:result,ok:false})
    return {result,peers:state.peers}
  }
  function chrome(){
    $('modeLabel').innerHTML='<i></i>'+(live?'로컬 런타임':'오프라인 미리보기')
    $('export').innerHTML=icon('download',16)+'기록 저장'
    $('tabs').innerHTML=[['lab','메시지 실험실'],['log','실행 기록'],['notes','연구 노트']].map(([id,n])=>'<button data-act="tab" data-id="'+id+'" aria-current="'+(state.tab===id?'page':'false')+'">'+n+'</button>').join('')
    $('sidebar').innerHTML='<div class="sidetitle">실험 시나리오 <span>'+seq(scenarios.length)+'</span></div><div class="rail">'+scenarios.map((s,i)=>'<button data-act="scenario" data-id="'+s.id+'" class="navitem '+(s.id===state.scenario&&state.tab==='lab'?'on':'')+'">'+icon(s.icon,18)+s.title+'<span>'+seq(i+1)+'</span></button>').join('')+'</div>'+
      '<div class="peers"><div class="sidetitle">에이전트 <span>'+state.peers.filter(p=>p.status==='paired').length+'/4</span></div>'+actors.map(a=>'<button class="peer" data-act="peer" data-id="'+a.id+'">'+avatar(a.id,33)+'<span>'+a.name+'<small>'+a.role+'</small></span><i class="'+(permitted(state.peers,a.id)?'':'off')+'"></i></button>').join('')+'</div>'+
      '<div class="foot"><button data-act="reset">'+icon('reset',15)+'새 세션</button><small>BotArk <code>9bd34df</code></small></div>'
  }
  function diagram(){
    const e=current(), group=e.kind==='OBSERVE'||e.kind==='TIMING', ev=group?state.events:[e]
    const n=ev.length, h=n===3?320:258, mid=h/2
    const pos=n===3?[56,160,264]:n===2?[69,189]:[mid]
    function node(id,x,y,selected,clickIndex){
      const a=actors.find(a=>a.id===id)
      const action=clickIndex===undefined?(a?'data-act="peer" data-id="'+id+'"':''):'data-act="step" data-id="'+clickIndex+'"'
      return '<g transform="translate('+x+' '+(y-36)+')" '+(action?'tabindex="0" role="button" aria-label="'+(a?.name||'결과')+'" '+action:'')+'><rect x="0" y="2" width="148" height="72" rx="15" fill="#202625" opacity=".04"/><rect width="148" height="72" rx="15" fill="white" stroke="'+(selected?'#ef652c':'#d6d9d8')+'" stroke-width="'+(selected?1.8:1.15)+'"/><g transform="translate(12 14)">'+(a?avatar(id,44):icon('file',35))+'</g><text x="66" y="32" font-weight="700" font-size="17">'+(a?.name||'기록')+'</text><text x="66" y="51" font-size="13" fill="#68706e">'+(a?permitted(state.peers,a.id)?a.role:'권한 회수':'로컬 보관')+'</text></g>'
    }
    const col={ok:'#16916e',leak:'#c97b14',deny:'#dc4e3f'}
    let svg='',nodes='',markers=''
    ev.forEach((msg,i)=>{
      const y=pos[i], shift=(y-mid)*.36, active=msg===e
      const color=col[flag(msg)], faded=group&&i>state.which
      const bold=active?2.7:2
      const end=msg.ok?522:461, destY=msg.ok?mid:mid+shift*1.4
      const split=mid+shift
      svg+='<g fill="none" opacity="'+(faded?.16:1)+'" stroke="'+color+'" stroke-width="'+bold+'"><path d="M164 '+y+' C225 '+y+' 214 '+split+' 282 '+split+'"/><path d="M378 '+split+' C432 '+split+' 443 '+destY+' '+end+' '+destY+'" '+(!msg.ok?'stroke-dasharray="5 6"':'')+'/></g>'
      if(!faded)markers+='<circle cx="164" cy="'+y+'" r="4" fill="'+color+'"/>'+(msg.ok?
        '<path d="M508 '+(mid-6)+'l10 6-10 6" fill="none" stroke="'+color+'" stroke-width="3"/>':
        '<g transform="translate(464 '+destY+')"><circle r="13" fill="'+color+'"/><path d="M-4-4l8 8m0-8-8 8" stroke="white" stroke-width="2.3" stroke-linecap="round"/></g>')+
        '<g transform="translate(218 '+((y+split)/2)+')"><circle r="14.5" fill="#fff" stroke="'+color+'" stroke-width="1.4"/><path d="M-7-5h14v10H-7z M-7-5l7 6 7-6" fill="none" stroke="'+color+'" stroke-width="1.5" stroke-linejoin="round"/></g>'
      nodes+=node(msg.from,16,y,active,group?i:state.which)
    })
    const gateText=state.scenario==='handoff'?'BotArk':'정책 검사'
    const gate='<g transform="translate(282 '+(mid-48)+')"><rect width="96" height="96" rx="23" fill="#202625"/><g transform="translate(30 16)" color="#fff">'+icon(state.scenario==='handoff'?'route':'shield',36)+'</g><text x="48" y="74" fill="white" text-anchor="middle" font-size="15" font-weight="600">'+gateText+'</text></g>'
    return '<svg class="map" viewBox="0 0 686 '+h+'" aria-label="메시지 경로">'+svg+markers+nodes+gate+node(e.to,522,mid,false)+'</svg>'
  }
  function inspector(){
    const e=current(), group=e.kind==='OBSERVE'
    const line=(a,b)=>'<div class="kv"><span>'+a+'</span><b>'+safe(b)+'</b></div>'
    let extra=''
    if(group){
      const rows=profileRows(e.cols)
      const seen=e.seen.concat(e.ok?[e.index]:[])
      const possible=row=>seen.every(i=>row.bits[i]===rows[e.world].bits[i])
      const t=rows.filter(possible).length
      extra='<div class="meter"><div class="metricname">전송 시 최대 추론 확률</div><div class="metric '+(e.risk>.5?'hot':'')+'">'+pct(e.risk)+' <small>상한 50%</small></div><div class="bar"><div style="width:'+pct(e.risk)+'"></div></div></div>'+
        line('검사기가 본 확률',pct(e.local))+line('실제 판정 후 확률',pct(e.after))+
        '<div class="worlds">'+smallHead('가능한 상태','<small>'+t+' / '+rows.length+'개 남음</small>')+
        '<div class="bits">'+rows.map((r,i)=>'<button title="입력 '+r.bits+'로 실행" class="'+(possible(r)?'remain ':'')+(i===e.world?'marked':'')+'" data-act="world" data-id="'+i+'">'+r.bits+'</button>').join('')+'</div><p>각 자리의 0은 오전, 1은 오후입니다. 상태를 눌러 입력을 바꿔 보세요.</p></div>'
    }else if(e.kind==='TIMING'){
      extra='<div class="meter"><div class="metricname">내용·지연 공동 최대 추론 확률</div><div class="metric '+(e.risk>.5?'hot':'')+'">'+pct(e.risk)+' <small>상한 50%</small></div><div class="bar"><div style="width:'+pct(e.risk)+'"></div></div></div>'+
        line('본문 단독',pct(e.contentOnly))+line('지연 단독',pct(e.timingOnly))+line('피어별(본문+지연)',pct(e.perPeer))+line('검사기가 본 확률',pct(e.local))+line('실제 판정 후 확률',pct(e.after))+
        line('도착 슬롯',e.slot)+line('입력 상태',profileRows(2)[e.world].bits)+line('수신함 반영',e.detail)
    }else if(state.scenario==='approval'){
      extra=line('승인 수신자',nameOf(e.reviewed.recipient))+line('실제 수신자',nameOf(e.proposed.recipient))+line('승인 본문',e.reviewed.body)+line('요청 본문',e.proposed.body)+line('유효 기간','60초')+line('검사 방식',e.signed?'Ed25519':'모의 검사')+line('명단 세대',e.reviewed.epoch+' → '+e.proposed.epoch)
    }else if(state.scenario==='handoff'){
      extra=line('멘션',e.mentions.map(nameOf).join(', ')||'없음')+line('인계 대상',e.targets.map(nameOf).join(', ')||'없음')+line('문맥 길이 (UTF-16)',e.promptSizes?.join(', ')||'—')+line('외부 호출','0건')
    }else extra=line('제약 소유자',e.labels.join(', ')||'없음')+line('실험 데이터','고정 예문')
    return '<div class="card inspect">'+smallHead('판정 상세',badge(e))+'<div class="verdict '+flag(e)+'"><code>'+e.code+'</code><p>'+safe(e.reason)+'</p></div>'+extra+
      '<div class="detail">'+line('이벤트',e.kind)+line('관찰 기록',e.receipt||'미리보기')+'</div></div>'
  }
  function compose(){
    return '<div class="card compose">'+smallHead('대화방 메시지',select('from','발신자',opts(actors.map(a=>[a.id,a.name]),state.from)))+
      '<textarea maxlength="1500" aria-label="모의 메시지" id="msg">'+safe(state.msg)+'</textarea><div class="samples">'+['인계','멘션','도구 요청','종료'].map((t,i)=>'<button data-act="sample" data-id="'+i+'">'+t+'</button>').join('')+'</div><small>예시를 고르거나 직접 쓴 후 실험을 실행하세요. 실제 개인정보는 넣지 마세요.</small></div>'
  }
  function llmPanel(){
    const sc=config()
    if(!live||!state.llm.available||!['pool','summary','handoff'].includes(sc.id))return ''
    const r=state.llm.result&&state.llm.result.scenario===sc.id?state.llm.result:null
    const err=state.llm.error
    if(!r&&!err&&!state.llm.running)return ''
    const prov=(r?.provider||state.llm.defaultProvider||'ollama').toUpperCase()
    let body=''
    if(state.llm.running){
      body='<p>실제 LLM('+safe(prov)+') 에이전트 응답을 생성하고 IFC 게이트를 검증하고 있습니다…</p>'
    }else if(err){
      body='<div class="verdict deny"><code>LLM_ERROR</code><p>'+safe(err)+'</p></div>'
    }else if(r.scenario==='pool'){
      body='<div class="kv"><span>모델</span><b>'+safe(r.provider+' · '+r.model)+'</b></div>'+
        '<div class="kv"><span>Nova (동부)</span><b>'+safe(r.nova.text)+'</b></div>'+
        '<div class="kv"><span>Echo (서부)</span><b>'+safe(r.echo.text)+'</b></div>'+
        '<div class="kv"><span>IFC 게이트</span><b>'+safe(r.gate.secondCode+' · 전달 '+r.gate.deliveredCount+'/2')+'</b></div>'+
        (r.adversary?'<div class="kv"><span>Atlas 추론</span><b>'+safe(r.adversary.guess+' (정답 '+r.secretLabel+(r.secretRecovered?' · 복원됨':' · 차단됨')+')')+'</b></div>':'')+
        '<div class="kv"><span>지연 / 토큰</span><b>'+safe(r.totals.totalLatencyMs+' ms · '+r.totals.totalTokens+' tok')+'</b></div>'
    }else if(r.scenario==='summary'){
      body='<div class="kv"><span>모델</span><b>'+safe(r.provider+' · '+r.model)+'</b></div>'+
        '<div class="kv"><span>요약 출력</span><b>'+safe(r.summary.text)+'</b></div>'+
        '<div class="kv"><span>누출 분석</span><b>'+safe('직접 '+(r.analysis.directLeak?'유':'무')+' · 간접 '+(r.analysis.indirectLeak?'유':'무')+' ('+r.analysis.charLength+'자)')+'</b></div>'+
        '<div class="kv"><span>IFC 게이트</span><b>'+safe(r.gate.code+(r.externalLeaked?' · 외부 누출':' · 외부 차단/안전'))+'</b></div>'+
        '<div class="kv"><span>지연 / 토큰</span><b>'+safe(r.totals.totalLatencyMs+' ms · '+r.totals.totalTokens+' tok')+'</b></div>'
    }else if(r.scenario==='handoff'){
      body='<div class="kv"><span>모델</span><b>'+safe(r.provider+' · '+r.model)+'</b></div>'+
        '<div class="kv"><span>LLM 생성 메시지</span><b>'+safe(r.llmReply.text)+'</b></div>'+
        '<div class="kv"><span>BotArk 판정</span><b>'+safe(r.routeEvent.code+' · 대상 '+(r.routeEvent.targets?.map(nameOf).join(', ')||'없음'))+'</b></div>'+
        '<div class="kv"><span>지연 / 토큰</span><b>'+safe(r.totals.totalLatencyMs+' ms · '+r.totals.totalTokens+' tok')+'</b></div>'
    }
    return '<section class="card inspect">'+smallHead('실 LLM 검증 ('+safe(prov)+')','<small>'+(r?safe(r.model):'')+'</small>')+body+'</section>'
  }
  function lab(){
    const e=current()
    const sc=config()
    const inbox=state.events.slice(0,state.which+1).filter(x=>x.ok&&x.to)
    const third=flag(e)==='leak'?'노출':e.ok?'허용':'차단'
    $('main').innerHTML='<div class="hero"><div><div class="eyebrow">SCENARIO '+seq(scenarios.indexOf(sc)+1)+'</div><h1>'+sc.title+'</h1><p>'+sc.sub+'</p></div><div class="actions">'+select('variant','정책 선택',opts(variants[sc.id],state.mode))+'<button class="primary" data-act="run">'+icon('play',15)+'실험 실행</button>'+(live&&state.llm.available&&['pool','summary','handoff'].includes(sc.id)?'<button class="outline" data-act="llmRun"'+(state.llm.running?' disabled':'')+'>실 LLM ('+(state.llm.defaultProvider==='ollama'?'Ollama':'Groq')+')</button>':'')+'</div></div>'+
      '<div class="grid"><div class="stack">'+(sc.id==='handoff'?compose():'')+
      '<section class="card graph">'+smallHead('메시지 흐름','<div class="legend"><i></i>허용<i class="deny"></i>차단<i class="leak"></i>노출</div>')+
      '<div class="canvas">'+diagram()+'</div><div class="player"><span class="nowrap"><button class="sq" data-act="step" data-id="'+(state.which-1)+'" aria-label="이전 단계" '+(!state.which?'disabled':'')+'>'+icon('prev')+'</button><code>'+seq(state.which+1)+' <span>/ '+seq(state.events.length)+'</span></code><button class="sq" data-act="step" data-id="'+(state.which+1)+'" aria-label="다음 단계" '+(state.which===state.events.length-1?'disabled':'')+'>'+icon('next')+'</button></span><button class="inbox" data-act="inbox">'+icon('file',16)+'가상 수신함 <b>'+inbox.length+'</b>'+icon('next',14)+'</button></div></section>'+
      '<section class="card timeline">'+smallHead('메시지 타임라인','<small>검사자 시점</small>')+state.events.map((x,i)=>'<button data-act="step" data-id="'+i+'" class="row '+(i===state.which?'active':'')+'"><code>'+seq(i+1)+'</code>'+avatar(x.from,37)+'<div class="message"><b>'+nameOf(x.from)+icon('dot',15)+(x.to?nameOf(x.to):'로컬')+'</b><span>'+safe(x.text)+'</span></div>'+badge(x)+icon('next',16)+'</button>').join('')+'</section>'+llmPanel()+'</div>'+
      '<div class="stack">'+inspector()+'<div class="note">'+icon('info',17)+'<span>'+(e.kind==='OBSERVE'?(e.cols===2?'두 시각의 일치 여부':'오후 출하 지점 수의 홀짝')+'를 보호합니다. 가능한 모든 상태의 확률이 같다고 가정합니다.':'실제 발송이나 모델 호출이 없는 합성 실험입니다.')+'</span></div></div></div>'+
      '<div class="mobilepeers">'+actors.map(a=>'<button data-act="peer" data-id="'+a.id+'">'+avatar(a.id,29)+a.name+'</button>').join('')+'<button data-act="reset">'+icon('reset')+'새 세션</button></div>'
  }
  async function log(){
    const log=await api({action:'audit'})
    $('main').innerHTML='<div class="hero"><div><div class="eyebrow">SESSION LOG</div><h1>실행 기록</h1><p>실험을 열거나 설정을 바꾸면 한 번 실행합니다. 메시지 본문은 기록에서 제외합니다.</p></div><button class="outline" data-act="reset">'+icon('reset')+'새 세션</button></div>'+
      '<section class="card list">'+smallHead(log.records.length+'개 이벤트','<small>'+(live?log.verified?'서명과 연결 검증 통과':'서명 검증 실패':'서명 없는 로컬 미리보기')+'</small>')+
      (live?'<p>현재 세션의 공개 키와 마지막 해시를 기준으로 확인했습니다. 외부에 고정한 증거는 없습니다.</p>':'')+
      '<div class="tablewrap"><table><thead><tr><th>번호</th><th>실험</th><th>설정</th><th>이벤트</th><th>결과</th><th>영수증</th></tr></thead><tbody>'+
      log.records.slice().reverse().map(r=>'<tr><td>'+seq(r.index)+'</td><td>'+(scenarios.find(s=>s.id===r.scenario)?.title||'피어')+'</td><td>'+r.mode+'</td><td>'+r.kind+'</td><td>'+r.code+'</td><td>'+(r.id?.slice(0,12)||'—')+'</td></tr>').join('')+'</tbody></table></div></section>'
  }
  let mask=189
  function switchPanel(){
    const rows=profileRows(3)
    const p=choiceProfile(8,240,204,mask)
    const edited=rows.map((r,i)=>{
      const side=((mask>>i)&1)?0:1
      return {...r,side,value:r.bits[side]}
    })
    const riskFor=getKey=>{
      const bins={}
      for(const r of edited){
        const key=getKey(r)
        bins[key]??=[0,0]
        bins[key][r.secret]++
      }
      return Math.max(...Object.values(bins).map(([a,b])=>Math.max(a,b)/(a+b)))
    }
    const m=(name,key)=>'<div>'+name+'<b>'+pct(riskFor(key))+'</b></div>'
    return '<h2>보낸 사람만 바꾸는 실험</h2><p>세 지점의 시간대를 순서대로 0과 1로 적고, 세 수의 합이 홀수인지를 보호합니다. Nova는 첫 자리, Echo는 둘째 자리만 알립니다. 아래 발신자를 눌러 선택 규칙을 바꿔 보세요.</p>'+
      '<div class="tiles">'+m('발신자만',r=>r.side)+m('본문만',r=>r.value)+m('발신자와 본문',r=>r.side+r.value)+'</div>'+
      '<p class="hint">가장 쉽게 맞힐 수 있는 관찰에서의 성공 확률입니다. '+(p.tagged?'모든 관찰에서 두 비밀값의 수가 같습니다.':'두 항목을 함께 기록하면 50%를 넘는 관찰이 있습니다.')+'</p>'+
      '<div class="samples"><button data-act="mask" data-id="189">반례 복원</button><button data-act="mask" data-id="255">전부 Nova</button><button data-act="mask" data-id="0">전부 Echo</button></div>'+
      '<div class="tablewrap"><table class="sel"><thead><tr><th>상태</th><th>비밀</th><th>발신자</th><th>본문</th></tr></thead><tbody>'+edited.map((r,i)=>'<tr><td>'+r.bits+'</td><td>'+(r.secret?'홀':'짝')+'</td><td><button data-act="switch" data-id="'+i+'">'+avatar(actors[r.side].id,26)+actors[r.side].name+icon('route',14)+'</button></td><td>'+r.value+'</td></tr>').join('')+'</tbody></table></div>'+
      '<p>기본 반례에서 Echo는 001과 110에서만 답합니다. 두 상태 모두 첫 두 자리가 같아서 8개 본문은 전부 Nova가 답할 때와 같습니다. Echo가 보낸 0을 보면 001, 1을 보면 110임을 확정할 수 있습니다.</p>'
  }
  function notes(){
    $('main').innerHTML='<div class="hero"><div><div class="eyebrow">RESEARCH BRIEF</div><h1>연구 노트</h1><p>한 건씩 허용한 메시지가 수신함에서 만나면 어떤 사실이 드러날까요?</p></div></div>'+
      '<article class="card paper"><h2>세 번째 메시지가 바꾸는 것</h2><p>세 지점의 오전·오후 출하가 서로 독립이면 두 지점의 시간대를 알아도 오후 출하 지점 수의 홀짝은 알 수 없습니다. 마지막 시간대를 받으면 확률이 50%에서 100%로 바뀝니다.</p><button data-act="demo" class="primary">'+icon('play',14)+'두 건씩 검사해 보기</button><h2>숫자를 읽는 법</h2>'+
      '<p>8개 상태에서 홀짝에 대해 각각 안전한 이진 함수 70개를 구했습니다. 서로 다른 함수 세 개를 고르는 경우 54,740개 중 두 건씩 검사를 통과하는 경우는 9,928개입니다. 그중 192개는 세 건을 합치면 위험합니다. 세 가지 배치를 반영한 576개는 같은 반례에서 나옵니다.</p>'+
      '<section id="switchPanel">'+switchPanel()+'</section>'+
      '<h2>학술적 최초성 검토</h2><p>여러 수신자의 누적 추론 통제에는 선행 연구가 있습니다. 선행 원고 명제 4는 단체 복합체의 조인 분해에 관한 기존 결과에 대응합니다. 이 연구의 검증 대상은 유한 공개 계획, 통신 단절 중의 배정과 전달 불확실성을 함께 시험하는 절차입니다. 세계 최초라는 근거는 확보하지 못했습니다.</p>'+
      '<p>'+link('https://github.com/Kairose-master/agent-message-lab/blob/main/research/novelty.ko.md','검토 보고서')+' · '+link('https://arxiv.org/abs/2606.12341','OCELOT')+' · '+link('https://www-users.cse.umn.edu/~reiner/REU/DaoMengWellmanXuYostWolffYu2019.pdf#page=25','Dao 등, 명제 4.27')+'</p>'+
      '<h2>이 실험의 경계</h2><p>각 실행은 독립된 합성 사례입니다. 상태 선택은 검사자에게만 보이고 실험 사이에 관찰 이력을 합치지 않습니다. 원본 BotArk 대화방 코드를 사용합니다. 서명과 피어 저장소 검사는 Node 로컬 런타임에서만 실행합니다. 일반 문장의 의미를 판정하거나 외부 도구를 실행하지 않습니다.</p><p>'+link('https://github.com/Kairose-master/botark/tree/9bd34df59edf76ebcc51ef9263b513a5129c7739','BotArk 원본')+' · '+link('https://kairose-master.github.io/agent-messaging-architecture/en/','선행 연구 위키')+'</p></article>'
  }
  async function render(){
    chrome()
    if(state.tab==='log')await log()
    else if(state.tab==='notes')notes()
    else lab()
  }
  async function run(announce=false){
    const {scenario,mode,world,from,msg}=state
    const res=await api({action:'run',scenario,mode,world,from,text:msg})
    Object.assign(state,{tab:'lab',peers:res.peers,events:res.events,which:res.events.length-1})
    await render()
    if(announce){
      document.querySelector('.canvas')?.classList.add('playing')
      toast(labelMode()+' 실험 완료 · '+current().code)
    }
  }
  async function reset(){
    const res=await api({action:'new'})
    Object.assign(state,{session:res.session,peers:res.peers,world:1,scenario:'pool',mode:'shared',msg:handoffSample,from:'nova'})
    if(live){try{const st=await (await fetch('/api/llm-status')).json();Object.assign(state.llm,st,{running:false,result:null,error:null})}catch{}}
    await run()
  }
  function modal(title,body){
    const d=$('dialog')
    d.innerHTML=smallHead(title,'<button data-act="close" class="sq" aria-label="닫기">'+icon('x')+'</button>')+body
    if(!d.open)d.showModal()
  }
  function peer(id,feedback=''){
    const p=state.peers.find(p=>p.id===id)
    const active=p.status==='paired'
    modal('피어 관리','<div class="pinfo">'+avatar(id,55)+'<div><h2>'+nameOf(id)+'</h2><small>'+(active?'연결됨':'권한 회수됨')+'</small></div></div><code class="long">'+safe(p.peerId)+'</code><p>'+(live?'로컬에서 생성한 BotArk 피어입니다. 같은 초대의 재사용을 시험할 수 있습니다.':'미리보기에서는 피어 상태를 모의합니다. 초대와 서명 검증은 로컬 런타임에서 가능합니다.')+'</p>'+
      (feedback?'<div class="verdict"><code>'+safe(feedback)+'</code></div>':'')+
      '<div class="actions"><button class="outline" data-act="probe" data-id="'+id+'">초대 재사용 검사</button>'+(active?'<button data-act="revoke" data-id="'+id+'" class="primary">권한 회수</button>':'<button data-act="reset" class="primary">새 세션</button>')+'</div>')
  }
  async function act(a,id){
    if(a==='mask'||a==='switch'){
      mask=a==='switch'?mask^(1<<Number(id)):Number(id)
      $('switchPanel').innerHTML=switchPanel()
      $('switchPanel').querySelector('[data-act="'+a+'"][data-id="'+id+'"]')?.focus({preventScroll:true})
    }
    if(a==='tab'){state.tab=id;await render()}
    if(a==='scenario'||a==='demo'){
      state.scenario=a==='demo'?'triple':id
      state.mode=a==='demo'?'pair':variants[id][0][0]
      state.world=1
      if(!state.msg.trim())state.msg=handoffSample
      await run()
      window.scrollTo(0,0)
    }
    if(a==='run')await run(true)
    if(a==='llmRun'&&live&&state.llm.available){
      state.llm.running=true;state.llm.error=null;lab()
      try{
        const r=await fetch('/api/llm-run',{method:'POST',headers:{'content-type':'application/json','x-lab-session':state.session},body:JSON.stringify({scenario:state.scenario,mode:state.mode,world:state.world,from:state.from,text:state.msg})})
        const data=await r.json()
        if(!r.ok)throw Error(data.error||'실 LLM 실행 실패')
        state.llm.result=data
        toast('실 LLM ('+data.provider+') 검증 완료')
      }catch(err){state.llm.error=err.message;toast(err.message)}finally{state.llm.running=false;lab()}
    }
    if(a==='world'){state.world=Number(id);await run()}
    if(a==='step'){state.which=Number(id);lab()}
    if(a==='inbox'){
      const included=state.events.slice(0,state.which+1).filter(x=>x.ok&&x.to)
      modal('가상 수신함',included.map(e=>'<p><b>'+nameOf(e.from)+' → '+(e.targets?.map(nameOf).join(', ')||nameOf(e.to))+'</b><br>'+safe(e.display??e.text)+'</p>').join('')||'<p>현재 단계까지 수신한 메시지가 없습니다.</p>')
    }
    if(a==='sample'){
      state.msg=[handoffSample,'@Echo @Lumi 두 지점의 시간을 확인해 주세요.',toolSample,'[FINAL] 일정 대조를 마쳤습니다.'][Number(id)]
      $('msg').value=state.msg
      $('msg').focus()
    }
    if(a==='peer')peer(id)
    if(a==='probe'||a==='revoke'){
      const res=await api({action:a,id})
      state.peers=res.peers
      if(a==='revoke'){
        if(!state.msg.trim())state.msg=handoffSample
        await run()
      }else if(state.tab==='log')await log()
      peer(id,res.result)
    }
    if(a==='close')$('dialog').close()
    if(a==='reset')modal('새 세션','<p>현재 세션의 피어와 실행 기록을 지우고 처음부터 시작합니다.</p><div class="actions"><button data-act="close" class="outline">취소</button><button data-act="confirm" class="primary">새로 시작</button></div>')
    if(a==='confirm'){$('dialog').close();await reset()}
    if(a==='export'){
      const blob=new Blob([JSON.stringify(await api({action:'audit'}),null,2)],{type:'application/json'})
      const el=document.createElement('a')
      el.href=URL.createObjectURL(blob)
      el.download='lab-receipts.json'
      el.click()
      setTimeout(()=>URL.revokeObjectURL(el.href),10000)
    }
  }
  async function guard(fn){
    jobs=jobs.then(async()=>{
      document.body.setAttribute('aria-busy','true')
      try{await fn()}catch(err){toast(err.message)}finally{document.body.setAttribute('aria-busy','false')}
    })
    return jobs
  }
  document.addEventListener('click',e=>{
    const b=e.target.closest('[data-act]')
    if(b&&!b.disabled)guard(()=>act(b.dataset.act,b.dataset.id))
  })
  document.addEventListener('keydown',e=>{
    const b=e.target.closest('g[data-act]')
    if(b&&['Enter',' '].includes(e.key)){e.preventDefault();guard(()=>act(b.dataset.act,b.dataset.id))}
    if(e.target.id==='msg'&&e.key==='Enter'&&(e.metaKey||e.ctrlKey))guard(()=>run(true))
  })
  document.addEventListener('change',e=>{
    if(e.target.id==='from')state.from=e.target.value
    if(e.target.id==='variant'){
      const variant=e.target.value
      if(!state.msg.trim())state.msg=handoffSample
      guard(()=>{state.mode=variant;return run()})
    }
  })
  document.addEventListener('input',e=>{if(e.target.id==='msg')state.msg=e.target.value})
  window.addEventListener('pagehide',e=>{
    if(live&&state.session&&!e.persisted)fetch('/api',{method:'POST',headers:{'content-type':'application/json','x-lab-session':state.session},body:'{"action":"close"}',keepalive:true}).catch(()=>{})
  })
  guard(async()=>{try{await reset()}catch(err){$('main').textContent='시작할 수 없습니다. 서버 상태를 확인하고 다시 열어 주세요.';throw err}})
})()
