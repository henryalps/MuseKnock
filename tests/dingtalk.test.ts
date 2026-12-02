import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { test } from 'node:test'
import { startConfiguredWorker } from './worker.ts'

const secret = 'dingtalk-test-app-secret'
const sign = (timestamp: string) =>
  createHmac('sha256', secret).update(timestamp + '\n' + secret).digest('base64')
const message = {
  msgId: 'msgAbc123==',
  msgtype: 'text',
  text: { content: 'Hello' },
  conversationId: 'cid1',
  senderNick: 'Alice',
  sessionWebhook: 'https://oapi.dingtalk.com/robot/sendBySession?session=secret',
}

test('DingTalk verifies signatures, deduplicates by msgId and hides the reply webhook', async (t) => {
  const worker = await startConfiguredWorker(undefined, { DINGTALK_APP_SECRET: secret })
  t.after(() => worker.close())
  const post = (body: unknown, headers: Record<string, string> = {}) =>
    fetch(new URL('/v1/hooks/dingtalk', worker.url), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    })
  const now = String(Date.now())
  const good = { timestamp: now, sign: sign(now) }
  assert.equal((await post(message)).status, 401)
  assert.equal((await post(message, { timestamp: now, sign: sign('1') })).status, 401)
  const old = String(Date.now() - 2 * 60 * 60 * 1000)
  assert.equal((await post(message, { timestamp: old, sign: sign(old) })).status, 401)
  assert.equal((await post({ msgtype: 'text' }, good)).status, 400)
  assert.equal((await post(message, good)).status, 200)
  assert.equal((await post(message, good)).status, 200)
  const events = await worker.storedEvents()
  assert.equal(events.length, 1)
  assert.equal(events[0].type, 'text')
  assert.match(events[0].text, /Hello/)
  assert.doesNotMatch(events[0].text, /sessionWebhook|sendBySession/)
})

test('DingTalk requires a configured app secret', async (t) => {
  const worker = await startConfiguredWorker()
  t.after(() => worker.close())
  const response = await fetch(new URL('/v1/hooks/dingtalk', worker.url), { method: 'POST' })
  assert.equal(response.status, 503)
})
