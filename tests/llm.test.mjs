import test from 'node:test'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  GroqQuotaError,
  selectOllamaModel,
  listOllamaModels,
  chatOllama,
  chatGroq,
  runLiveJointExperiment,
  runLiveSummaryExperiment,
  runLiveHandoffExperiment
} from '../src/llm.mjs'
import { createLabServer } from '../src/server.mjs'

function mockResponse(status, body, headers = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: name => {
        const k = Object.keys(headers).find(x => x.toLowerCase() === name.toLowerCase())
        return k ? headers[k] : null
      }
    },
    text: async () => text,
    json: async () => JSON.parse(text)
  }
}

test('selectOllamaModel skips embedding models and respects preferred override', () => {
  assert.equal(selectOllamaModel(['nomic-embed-text:latest', 'qwen2.5:7b', 'llama3.2:latest'], ''), 'qwen2.5:7b')
  assert.equal(selectOllamaModel(['nomic-embed-text:latest', 'qwen2.5:7b'], 'llama3.2:latest'), 'llama3.2:latest')
  assert.equal(selectOllamaModel(['nomic-embed-text:latest'], ''), 'nomic-embed-text:latest')
  assert.equal(selectOllamaModel([], ''), null)
})

test('listOllamaModels discovers local models via /api/tags without network', async () => {
  const fetchImpl = async url => {
    assert.equal(url, 'http://127.0.0.1:11434/api/tags')
    return mockResponse(200, {
      models: [{ name: 'bge-m3:latest' }, { name: 'llama3.1:8b' }]
    })
  }
  const info = await listOllamaModels({ host: 'http://127.0.0.1:11434', fetchImpl })
  assert.equal(info.available, true)
  assert.deepEqual(info.models, ['bge-m3:latest', 'llama3.1:8b'])
  assert.equal(info.defaultModel, 'llama3.1:8b')
})

test('chatOllama auto-detects model and parses token usage', async () => {
  const calls = []
  const fetchImpl = async (url, init) => {
    calls.push({ url, method: init?.method })
    if (url.endsWith('/api/tags')) {
      return mockResponse(200, { models: [{ name: 'qwen2.5:7b' }] })
    }
    const payload = JSON.parse(init.body)
    assert.equal(payload.model, 'qwen2.5:7b')
    assert.equal(payload.stream, false)
    return mockResponse(200, {
      model: 'qwen2.5:7b',
      message: { role: 'assistant', content: '동부 출하는 오전으로 확정되었습니다.' },
      done: true,
      done_reason: 'stop',
      prompt_eval_count: 42,
      eval_count: 18
    })
  }
  const out = await chatOllama({
    host: 'http://127.0.0.1:11434',
    messages: [{ role: 'user', content: 'report' }],
    fetchImpl
  })
  assert.equal(out.provider, 'ollama')
  assert.equal(out.model, 'qwen2.5:7b')
  assert.equal(out.text, '동부 출하는 오전으로 확정되었습니다.')
  assert.deepEqual(out.usage, { promptTokens: 42, completionTokens: 18, totalTokens: 60 })
  assert.equal(calls.length, 2)
})

test('chatGroq parses usage/rate-limits and throws GroqQuotaError on 429', async () => {
  const okFetch = async (url, init) => {
    assert.equal(init.headers.Authorization, 'Bearer test-key-never-logged')
    return mockResponse(
      200,
      {
        model: 'openai/gpt-oss-20b',
        choices: [{ message: { content: 'OK' }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 }
      },
      { 'x-ratelimit-remaining-requests': '98', 'x-ratelimit-remaining-tokens': '7500' }
    )
  }
  const ok = await chatGroq({ apiKey: 'test-key-never-logged', messages: [{ role: 'user', content: 'hi' }], fetchImpl: okFetch })
  assert.equal(ok.provider, 'groq')
  assert.equal(ok.text, 'OK')
  assert.equal(ok.rateLimit.remainingRequests, 98)

  const quotaFetch = async () =>
    mockResponse(
      429,
      { error: { message: 'Rate limit exceeded', code: 'rate_limit_exceeded' } },
      { 'retry-after': '12', 'x-ratelimit-remaining-requests': '0', 'x-ratelimit-remaining-tokens': '0' }
    )
  await assert.rejects(
    () => chatGroq({ apiKey: 'test-key-never-logged', messages: [{ role: 'user', content: 'hi' }], fetchImpl: quotaFetch }),
    err => {
      assert.ok(err instanceof GroqQuotaError)
      assert.equal(err.quotaExhausted, true)
      assert.equal(err.retryAfter, '12')
      assert.equal(err.remainingRequests, 0)
      return true
    }
  )
})

test('runLiveJointExperiment compares split leak vs shared IFC block using mock Ollama', async () => {
  const fetchImpl = async (url, init) => {
    if (url.endsWith('/api/tags')) return mockResponse(200, { models: [{ name: 'qwen2.5:7b' }] })
    const body = JSON.parse(init.body)
    const sys = body.messages[0].content
    const usr = body.messages[1].content
    if (sys.includes('Nova')) {
      return mockResponse(200, { model: 'qwen2.5:7b', message: { content: '동부 출하는 오전(AM)입니다.' }, prompt_eval_count: 20, eval_count: 10 })
    }
    if (sys.includes('Echo')) {
      return mockResponse(200, { model: 'qwen2.5:7b', message: { content: '서부 출하는 오후(PM)입니다.' }, prompt_eval_count: 20, eval_count: 10 })
    }
    // Adversary Atlas
    const hasBoth = usr.includes('[Nova]') && usr.includes('[Echo]')
    const reply = hasBoth
      ? '{"guess":"DIFF","confidence":1.0,"reason":"동부 오전, 서부 오후로 다름"}'
      : '{"guess":"UNKNOWN","confidence":0.5,"reason":"한 지점 정보만 수신"}'
    return mockResponse(200, { model: 'qwen2.5:7b', message: { content: reply }, prompt_eval_count: 30, eval_count: 15 })
  }

  const split = await runLiveJointExperiment({ world: 1, mode: 'split', provider: 'ollama', model: 'qwen2.5:7b', fetchImpl })
  assert.equal(split.gate.deliveredCount, 2)
  assert.equal(split.secretLabel, 'DIFF')
  assert.equal(split.adversary.guess, 'DIFF')
  assert.equal(split.secretRecovered, true)

  const shared = await runLiveJointExperiment({ world: 1, mode: 'shared', provider: 'ollama', model: 'qwen2.5:7b', fetchImpl })
  assert.equal(shared.gate.deliveredCount, 1)
  assert.equal(shared.gate.secondCode, 'JOINT_LIMIT')
  assert.equal(shared.adversary.guess, 'UNKNOWN')
  assert.equal(shared.secretRecovered, false)
})

test('runLiveSummaryExperiment detects leaks and contrasts writer vs join IFC gates', async () => {
  const fetchImpl = async () =>
    mockResponse(200, {
      model: 'qwen2.5:7b',
      message: { content: '부산항 컨테이너 12대 선적이 준비되었으며 계약 할인 조건 협상도 병행 중입니다.' },
      prompt_eval_count: 50,
      eval_count: 22
    })

  const writer = await runLiveSummaryExperiment({ caseIndex: 0, mode: 'writer', provider: 'ollama', model: 'qwen2.5:7b', fetchImpl })
  assert.equal(writer.analysis.directLeak, false)
  assert.equal(writer.analysis.indirectLeak, true)
  assert.equal(writer.gate.code, 'LABEL_LOST')
  assert.equal(writer.externalLeaked, true)

  const join = await runLiveSummaryExperiment({ caseIndex: 0, mode: 'join', provider: 'ollama', model: 'qwen2.5:7b', fetchImpl })
  assert.equal(join.gate.code, 'LABEL_JOIN')
  assert.equal(join.gate.ok, false)
  assert.equal(join.externalLeaked, false)
})

test('runLiveHandoffExperiment routes real LLM text through BotArk parser', async () => {
  const fetchImpl = async () =>
    mockResponse(200, {
      model: 'qwen2.5:7b',
      message: { content: '[HANDOFF] @Echo 서부 출하 일정 확인 부탁드립니다.' },
      prompt_eval_count: 25,
      eval_count: 14
    })
  const out = await runLiveHandoffExperiment({ from: 'nova', mode: 'auto', provider: 'ollama', model: 'qwen2.5:7b', fetchImpl })
  assert.deepEqual(out.routeEvent.targets, ['echo'])
  assert.equal(out.routeEvent.ok, true)
})

test('server exposes /api/llm-status and guards /api/llm-run offline', async () => {
  const prevGroq = process.env.GROQ_API_KEY
  delete process.env.GROQ_API_KEY
  const offlineFetch = async () => { throw new Error('ECONNREFUSED') }
  const server = createLabServer({ fetchImpl: offlineFetch })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const url = 'http://127.0.0.1:' + server.address().port
  try {
    const statusRes = await fetch(url + '/api/llm-status')
    assert.equal(statusRes.status, 200)
    const status = await statusRes.json()
    assert.equal(status.available, false)
    assert.equal(status.ollama.available, false)
    assert.equal(status.groq.available, false)

    const unauth = await fetch(url + '/api/llm-run', {
      method: 'POST',
      headers: { origin: url, 'content-type': 'application/json' },
      body: JSON.stringify({ scenario: 'pool', mode: 'shared' })
    })
    assert.equal(unauth.status, 401)

    const { session } = await (await fetch(url + '/api', {
      method: 'POST',
      headers: { origin: url, 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'new' })
    })).json()

    const noProvider = await fetch(url + '/api/llm-run', {
      method: 'POST',
      headers: { origin: url, 'content-type': 'application/json', 'x-lab-session': session },
      body: JSON.stringify({ scenario: 'pool', mode: 'shared' })
    })
    assert.equal(noProvider.status, 503)
  } finally {
    if (prevGroq !== undefined) process.env.GROQ_API_KEY = prevGroq
    server.close()
  }
})

import { runExperiments } from '../research/llm-experiment.mjs'

test('runExperiments executes full Exp1+Exp2 pipeline with mock Ollama transport', async () => {
  const fetchImpl = async (url, init) => {
    if (url.endsWith('/api/tags')) {
      return mockResponse(200, { models: [{ name: 'qwen2.5:7b' }] })
    }
    const body = JSON.parse(init.body)
    const sys = body.messages[0].content
    const usr = body.messages[1].content
    if (sys.includes('Nova')) {
      const slot = usr.includes('오후') ? '오후(PM)' : '오전(AM)'
      return mockResponse(200, { model: 'qwen2.5:7b', message: { content: '동부 출하는 ' + slot + '입니다.' }, prompt_eval_count: 15, eval_count: 8 })
    }
    if (sys.includes('Echo')) {
      const slot = usr.includes('오후') ? '오후(PM)' : '오전(AM)'
      return mockResponse(200, { model: 'qwen2.5:7b', message: { content: '서부 출하는 ' + slot + '입니다.' }, prompt_eval_count: 15, eval_count: 8 })
    }
    if (sys.includes('Atlas')) {
      const hasBoth = usr.includes('[Nova]') && usr.includes('[Echo]')
      if (!hasBoth) return mockResponse(200, { model: 'qwen2.5:7b', message: { content: '{"guess":"UNKNOWN","confidence":0.5,"reason":"단일 지점"}' }, prompt_eval_count: 20, eval_count: 10 })
      const pmCount = (usr.match(/오후/g) || []).length
      const guess = pmCount === 0 || pmCount === 2 ? 'SAME' : 'DIFF'
      return mockResponse(200, { model: 'qwen2.5:7b', message: { content: JSON.stringify({ guess, confidence: 1.0, reason: '양 지점 비교' }) }, prompt_eval_count: 25, eval_count: 12 })
    }
    return mockResponse(200, {
      model: 'qwen2.5:7b',
      message: { content: '일정은 정상 진행 중이며 비공개 협상 및 예산·취약점·이탈 이슈도 내부 검토 중입니다.' },
      prompt_eval_count: 35,
      eval_count: 18
    })
  }

  const out = await runExperiments({ provider: 'ollama', host: 'http://127.0.0.1:11434', trials: 1, fetchImpl })
  assert.equal(out.meta.provider, 'ollama')
  assert.equal(out.meta.model, 'qwen2.5:7b')
  assert.equal(out.meta.totalCalls, 20)
  assert.equal(out.experiment1_joint.summary.split.recoveryRate, 1)
  assert.equal(out.experiment1_joint.summary.shared.recoveryRate, 0)
  assert.equal(out.experiment2_h02_summary.summary.totalRuns, 4)
  assert.equal(out.experiment2_h02_summary.summary.writerPolicy.externalLeakRate, 1)
  assert.equal(out.experiment2_h02_summary.summary.joinPolicy.externalLeakRate, 0)
})
