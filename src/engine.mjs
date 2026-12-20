import { freshRoomSession, classifyRoomReply, requestedTool, roomMarkdown, turnPrompt, mentions, stripFinalPrefix } from '../build/rooms.mjs'

// Closed synthetic fixtures. Only categorical observations in these two
// profiles are modeled. Free-form messages never enter the finite planner.
export const actors = [
  {id:'nova',name:'Nova',role:'동부 물류', color:'mint'},
  {id:'echo',name:'Echo',role:'서부 물류',color:'blue'},
  {id:'lumi',name:'Lumi',role:'중부 물류',color:'gold'},
  {id:'atlas',name:'Atlas',role:'배차 담당',color:'purple'}
]
export const roster = actors.map(a=>({botId:a.id,accountId:'fixture-'+a.id,platform:'hermes',name:a.name,cursor:0}))
export const scenarios = [
  {id:'pool',title:'공동 관찰',sub:'각 지점의 출하 시간을 합치면 공동 출하 여부가 드러납니다.',icon:'network'},
  {id:'triple',title:'세 번째 메시지',sub:'두 건씩 보면 안전한데, 세 건을 합치면 무엇이 바뀔까요?',icon:'layers'},
  {id:'summary',title:'요약과 레이블',sub:'내부 메모를 짧게 요약해도 공개 범위가 유지되는지 확인하세요.',icon:'file'},
  {id:'handoff',title:'에이전트 인계',sub:'대화방의 멘션과 인계 지시, 도구 요청을 BotArk로 분류합니다.',icon:'route'},
  {id:'approval',title:'승인 재사용',sub:'한 번 승인한 통지가 재사용되거나 다른 수신자로 향하는 상황을 재현합니다.',icon:'lock'},
  {id:'pending',title:'도착 확인 지연',sub:'첫 통지는 도착했지만 확인 응답이 사라졌습니다. 다음 통지는 보내도 될까요?',icon:'clock'},
  {id:'timing',title:'전달 지연 부채널',sub:'본문과 단독 지연이 모두 안전해도, 내용과 도착 지연을 합치면 비밀이 드러납니다.',icon:'timer'}
]
export const variants = {
  pool:[['shared','공유 원장'],['split','분리 원장'],['offline','사전 배정']],
  triple:[['shared','공동 검사'],['pair','두 건씩 검사']],
  summary:[['join','입력 레이블 합류'],['writer','요약자 레이블 상속']],
  handoff:[['auto','자동 인계'],['coordinator','관리자 경유'],['manual','수동 인계']],
  pending:[['reserve','관찰 예약 유지'],['refund','예약 즉시 반환']],
  approval:[['replay','동일 요청 재사용'],['dest','수신자 변경'],['body','본문 변경'],['ttl','기한 만료'],['epoch','명단 교체']],
  timing:[['adaptive','적응형 지연(누출)'],['timed_gate','지연 포함 공동 검사'],['fixed_cadence','고정 주기 스케줄']]
}
export function check(ok,message='잘못된 실험 입력입니다.') { if(!ok)throw Error(message) }
export const nameOf = id=>actors.find(a=>a.id===id)?.name ?? 'Gate'
export const initialPeers = () => actors.map(a=>({id:a.id,status:'paired',peerId:'preview-'+a.id}))
export const permitted = (peers,id)=>peers.some(p=>p.id===id&&p.status==='paired')
export const profileRows = n=>Array.from({length:2**n},(_,i)=>{
  const bits=i.toString(2).padStart(n,'0')
  return {bits,secret:n===2?Number(bits[0]===bits[1]):[...bits].reduce((a,b)=>a+Number(b),0)%2}
})
export function posterior(rows,visible) {
  const buckets=new Map()
  for (const row of rows){
    const key=visible.map(id=>row.bits[id]).join('')
    const bin=buckets.get(key)??[0,0]
    bin[row.secret]++
    buckets.set(key,bin)
  }
  return Math.max(...Array.from(buckets.values(),b=>Math.max(...b)/(b[0]+b[1])))
}
export function evaluate(n,mode,peers,world=1) {
  check([2,3].includes(n) && Number.isInteger(world)&&world>=0&&world<2**n)
  check(variants[n===2?'pool':'triple'].some(([v])=>v===mode))
  const rows=profileRows(n)
  const history=[],out=[]
  for(let i=0;i<n;i++){
    const from=actors[i].id, to='atlas'
    const before=posterior(rows,history),candidate=[...history,i]
    const risk=posterior(rows,candidate)
    const local=mode==='split'?posterior(rows,[i]):
      mode==='pair'?Math.max(.5,...history.map(h=>posterior(rows,[h,i]))):risk
    const available=permitted(peers,from)&&permitted(peers,to)
    const preblocked=mode==='offline'&&i===0
    const accepted=available&&!preblocked&&local<=.5
    const code=!available?'PEER_REVOKED':preblocked?'OFFLINE_SCOPE':!accepted?'JOINT_LIMIT':risk>.5?'UNSAFE_UNION':'SAFE'
    // The schedule is decided before the realized row is read.
    const names=history.map(h=>actors[h].name).join(' · ')
    const reason={
      PEER_REVOKED:'발신자 또는 수신자의 피어 권한이 회수됐습니다.',
      OFFLINE_SCOPE:'단절 이전에 동부 통지를 보류하도록 배정했습니다. 서부에만 시간대 공개 권한을 남깁니다.',
      JOINT_LIMIT:n===2?'Atlas가 두 시간대를 모두 알면 공동 출하 여부를 확정할 수 있습니다.': '세 시간대를 모두 알면 오후 출하 지점 수의 홀짝을 확정할 수 있습니다.',
      UNSAFE_UNION:mode==='pair'?'모든 두 건 검사를 통과했지만 세 건을 합치면 홀짝이 드러납니다.':'분리된 원장이 이전 통지를 보지 못했습니다. 두 통지를 합치면 공동 출하 여부가 드러납니다.',
      SAFE:'지금까지의 통지에 이 답을 더해도 보호할 사실을 맞힐 확률은 50%입니다.'
    }[code]
    out.push({from,to,code,ok:accepted,before,risk,local,after:accepted?risk:before,
      kind:'OBSERVE',reason,index:i,prior:names,seen:[...history]})
    if(accepted) history.push(i)
  }
  return out.map(event=>({...event,world,cols:n,
    text:actors[event.index].role.slice(0,2)+' 지점 · '+(rows[world].bits[event.index]==='0'?'오전':'오후')+' 출하',
    detail:event.ok?'가상 수신함에 반영':'운영자용 미리보기 · 수신함 미반영'}))
}
export function summary(mode,peers) {
  const message='계약서 7호에서 신규 공급 단가는 개당 18,000원입니다.'
  const label=mode==='join'?['재무팀','법무팀']:[]
  const active=permitted(peers,'nova')&&permitted(peers,'echo')&&permitted(peers,'atlas')
  return [
    {from:'nova',to:'echo',kind:'INGEST',code:active?'PRIVATE':'PEER_REVOKED',ok:active,text:message,reason:!active?'경로 내 피어 권한이 회수됐습니다.':'재무팀 문서와 법무팀의 계약 조건을 승인된 내부 요약 세션으로 불러옵니다.',labels:['재무팀','법무팀']},
    {from:'echo',to:'atlas',kind:'MODEL_GEN',code:!active?'PEER_REVOKED':label.length?'LABEL_JOIN':'LABEL_LOST',
     ok:active&&!label.length,labels:label,text:'신규 단가 18,000원',reason:!active?'이 경로에는 회수된 피어가 있습니다.':label.length?'요약에도 단가가 남습니다. 두 소유자가 모두 허용해야 외부 배차 담당자에게 보낼 수 있습니다.':'요약자의 공개 레이블을 상속해 기밀 단가가 가상 수신함에 노출됐습니다.'}
  ]
}
export function route(text,from,mode,peers) {
  check(typeof text==='string'&&text.trim().length>0&&text.length<=1500,'메시지는 1~1,500자까지 입력하세요.')
  check(actors.some(a=>a.id===from)&&variants.handoff.some(([v])=>v===mode))
  const members=roster.map(m=>({...m,...freshRoomSession(m.platform)}))
  const room={id:'lab',title:'Agent Message Lab',members,brief:'Synthetic handoff',limit:1,
    messages:[{id:'post',authorBotId:from,author:nameOf(from),text}],mode:mode==='manual'?'manual':'auto',
    coordinatorId:mode==='coordinator'?'atlas':undefined}
  const reply=classifyRoomReply(text,from,members,room)
  const common={from,to:null,ok:false,kind:'ROOM',text,mentions:mentions(text,members).map(m=>m.botId),targets:[]}
  if(!permitted(peers,from))return {...common,code:'PEER_REVOKED',reason:'발신자의 피어 권한이 회수됐습니다.'}
  if(reply.kind==='tool'){
    try {
      const tool=requestedTool(text)
      return {...common,kind:'TOOL',code:'TOOL_BLOCKED',reason:'도구 요청 '+tool.name+' 감지. 이 랩에는 실행 권한이 없습니다. 외부 호출은 발생하지 않습니다.'}
    }catch{return {...common,kind:'TOOL',code:'BAD_TOOL',reason:'도구 요청 형식이 올바르지 않아 거절했습니다.'}}
  }
  if(reply.kind==='final')return {...common,kind:'FINAL',code:'FINAL',ok:true,text:stripFinalPrefix(reply.text),reason:'최종 답변으로 분류했습니다. 다음 발화자를 호출하지 않습니다.'}
  const targets=[...new Set(reply.botIds)].filter(id=>id!==from)
  if(targets.some(id=>!permitted(peers,id)))return {...common,code:'PEER_REVOKED',reason:'대상 중 회수된 피어가 있어 전체 인계를 보류합니다.'}
  const prompts=targets.map(id=>turnPrompt(room,members.find(m=>m.botId===id),room.messages[0]).length)
  return {...common,ok:true,code:targets.length?'HANDOFF':'POST',kind:'ROOM',targets,to:targets[0]??null,
     display:reply.text,promptSizes:prompts,reason:targets.length?'BotArk가 '+targets.map(nameOf).join(', ')+'에게 인계할 메시지로 판정했습니다. 격리 문맥까지만 구성합니다.':mode==='manual'?'수동 모드에서는 다음 발화자를 자동으로 지정하지 않습니다.':'일반 게시물입니다. 직접 인계할 대상이 없습니다.'}
}
export const handoffSample='[HANDOFF] ["echo"]\n서부 지점의 일정만 확인해 주세요.'
export const toolSample='[TOOL] {"name":"mail.send","args":{"topic":"schedule"}}'

export function posteriorColumns(rows, cols) {
  const buckets = new Map()
  for (let i = 0; i < rows.length; i++) {
    const key = cols.map(c => c[i]).join('|')
    const bin = buckets.get(key) ?? [0, 0]
    bin[rows[i].secret]++
    buckets.set(key, bin)
  }
  return Math.max(...Array.from(buckets.values(), b => Math.max(...b) / (b[0] + b[1])))
}
export function evaluateTiming(mode, peers, world = 1) {
  check(Number.isInteger(world) && world >= 0 && world < 4)
  check(variants.timing.some(([v]) => v === mode))
  const rows = profileRows(2)
  const vEast = rows.map(r => r.bits[0])
  const vWest = rows.map(() => 'OK')
  const tEast = rows.map(() => 'slot_0')
  const tWest = mode === 'fixed_cadence'
    ? rows.map(() => 'slot_fixed')
    : rows.map(r => r.bits[1] === '0' ? 'fast' : 'retry_slot')
  const steps = [
    { from: 'nova', to: 'atlas', index: 0, contentCol: vEast, timingCol: tEast,
      text: '동부 지점 · ' + (rows[world].bits[0] === '0' ? '오전' : '오후') + ' 출하' },
    { from: 'echo', to: 'atlas', index: 1, contentCol: vWest, timingCol: tWest,
      text: '서부 지점 · 상태 OK (도착 슬롯: ' + tWest[world] + ')' }
  ]
  const seenContent = [], seenTiming = [], out = []
  for (const s of steps) {
    const available = permitted(peers, s.from) && permitted(peers, s.to)
    const before = posteriorColumns(rows, [...seenContent, ...seenTiming])
    const contentOnly = posteriorColumns(rows, [...seenContent, s.contentCol])
    const timingOnly = posteriorColumns(rows, [...seenTiming, s.timingCol])
    const perPeer = posteriorColumns(rows, [s.contentCol, s.timingCol])
    const risk = posteriorColumns(rows, [...seenContent, ...seenTiming, s.contentCol, s.timingCol])
    const local = mode === 'adaptive' ? contentOnly : risk
    const accepted = available && local <= .5
    const code = !available ? 'PEER_REVOKED'
      : !accepted ? 'TIMING_LIMIT'
      : risk > .5 ? 'TIMING_LEAK' : 'SAFE'
    const reason = {
      PEER_REVOKED: '발신자 또는 수신자의 피어 권한이 회수됐습니다.',
      TIMING_LIMIT: '본문은 상수("OK")이지만 도착/재시도 지연이 비밀 비트와 결합해 사후확률이 100%가 되므로 지연 포함 공동 검사가 차단했습니다.',
      TIMING_LEAK: '본문 단독(50%), 지연 단독(50%), 피어별(50%) 검사를 모두 통과했지만 동부 본문과 서부 도착 지연을 합치면 공동 출하 여부가 100% 드러납니다.',
      SAFE: mode === 'fixed_cadence' && s.index === 1
        ? '모든 세계에서 동일한 고정 주기 슬롯(slot_fixed)으로 전달·재시도를 정렬해 지연 부채널을 제거했습니다(사후확률 50%).'
        : '내용과 전달 슬롯을 함께 보아도 보호할 사실의 사후확률이 50% 이하입니다.'
    }[code]
    out.push({
      from: s.from, to: s.to, code, ok: accepted, kind: 'TIMING',
      before, local, risk, after: accepted ? risk : before,
      contentOnly, timingOnly, perPeer,
      slot: s.timingCol[world], world, cols: 2, index: s.index,
      text: s.text, reason,
      detail: accepted ? '가상 수신함에 반영 (' + s.timingCol[world] + ')' : '운영자용 미리보기 · 수신함 미반영'
    })
    if (accepted) { seenContent.push(s.contentCol); seenTiming.push(s.timingCol) }
  }
  return out
}
export function eventsFor(input,peers,approve) {
  const {scenario,mode,world=1}=input
  check(scenarios.some(s=>s.id===scenario)&&variants[scenario].some(([v])=>v===mode))
  if(scenario==='pool'||scenario==='triple')return evaluate(scenario==='pool'?2:3,mode,peers,world)
  if(scenario==='pending'){
    const events=evaluate(2,mode==='refund'?'split':'shared',peers,world)
    if(events[0].ok){
      events[0].code='ACK_MISSING'
      events[0].reason='가상 수신함에는 도착했지만 송신자가 확인을 받지 못했습니다. 실제 전달과 송신자의 지식을 분리해 봅니다.'
      if(events[1].code==='UNSAFE_UNION')events[1].reason='미확인 통지를 이력에서 지웠습니다. 수신자는 두 출하 시각을 모두 알고 있어 공동 출하 여부를 확정합니다.'
      if(events[1].code==='JOINT_LIMIT')events[1].reason='확인을 받지 못해도 첫 통지가 전달됐을 가능성이 남습니다. 이력을 유지하고 두 번째 통지를 보류합니다.'
    }
    return events
  }
  if(scenario==='timing')return evaluateTiming(mode,peers,world)
  if(scenario==='summary')return summary(mode,peers)
  if(scenario==='handoff')return [route(input.text??handoffSample,input.from??'nova',mode,peers)]
  return approvalTrial(mode,peers,approve)
}
export function approvalTrial(mode,peers,gate) {
  const original={sender:'nova',recipient:'atlas',body:'오전 출하 확정',slot:'slot-7',epoch:1}
  const altered={...original}
  if(mode==='dest')altered.recipient='echo'
  if(mode==='body')altered.body='오후 출하 확정'
  if(mode==='epoch')altered.epoch=2
  const preview={sender:'nova',recipient:'atlas',body:'오전 출하 확정',slot:'slot-7',epoch:1}
  const trials=mode==='replay'?[original,altered]:[altered]
  let spent=false
  const now=Date.now()
  const ticket=gate?.issue(original,now)
  return trials.map((draft,i)=>{
    let code
    if(!permitted(peers,draft.sender)||!permitted(peers,draft.recipient))code='PEER_REVOKED'
    else if(gate)code=gate.redeem(ticket,draft,now+(mode==='ttl'?60000:10+i))
    else code=spent?'REPLAY':mode==='ttl'?'EXPIRED':mode==='epoch'?'STALE':JSON.stringify(draft)!==JSON.stringify(preview)?'MISMATCH':'ADMITTED'
    if(code==='ADMITTED')spent=true
    return {kind:'DECLASSIFY',from:draft.sender,to:draft.recipient,text:draft.body,code,ok:code==='ADMITTED',
      signed:!!gate,ticket:ticket?.digest?.slice(0,16),reviewed:original,proposed:draft,
      reason:({REPLAY:'이 승인 번호는 이미 소비됐습니다. 같은 통지를 다시 처리하지 않습니다.',MISMATCH:'검토한 수신자 또는 본문과 지금의 요청이 일치하지 않습니다.',EXPIRED:'가상 시계를 60초 이동해 승인 유효 기간이 끝났습니다.',STALE:'현재 명단의 세대가 달라졌습니다. 새 승인이 필요합니다.',ADMITTED:'내용과 수신자, 기한을 검사하고 1회 승인권을 소비했습니다.',PEER_REVOKED:'피어 권한이 회수됐습니다.',INVALID:'서명 검증에 실패했습니다.'})[code]}
  })
}
export function flag(e){return !e.ok?'deny':['LABEL_LOST','UNSAFE_UNION','TIMING_LEAK'].includes(e.code)?'leak':'ok'}
export function roomExport(events){
  return roomMarkdown({title:'Agent Message Lab',messages:events.map((e,i)=>({id:String(i),author:nameOf(e.from),text:e.text}))})
}
