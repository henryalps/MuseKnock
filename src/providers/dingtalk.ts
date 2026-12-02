import { HTTPException } from 'hono/http-exception'
import { z } from 'zod'
import { identifier } from '../identifiers.ts'
import { parseJson, verifyHmac, type ProviderDelivery } from '../provider.ts'
import type { WorkerEnv } from '../webhook.ts'

// DingTalk signs robot callbacks with HMAC-SHA256 over `${timestamp}\n${appSecret}`,
// keyed by the app secret, and sends the base64 digest in the `sign` header.
const maxClockSkewMs = 60 * 60 * 1000
const messageSchema = z.looseObject({
  msgId: z.string().regex(/^[!-~]{1,128}$/),
  msgtype: z.string().optional(),
  conversationId: z.string().optional(),
  conversationType: z.string().optional(),
  senderNick: z.string().optional(),
  senderStaffId: z.string().optional(),
  createAt: z.union([z.number(), z.string()]).optional(),
  isInAtList: z.boolean().optional(),
  text: z.looseObject({ content: z.string().optional() }).optional(),
  content: z.unknown().optional(),
})

function decodeSignature(value: string): Uint8Array<ArrayBuffer> | undefined {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(value)) return undefined
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0))
}

export async function dingtalk(
  request: Request,
  env: WorkerEnv['Bindings'],
): Promise<ProviderDelivery> {
  const secret = env.DINGTALK_APP_SECRET
  if (!secret) throw new HTTPException(503, { message: 'Configure DINGTALK_APP_SECRET' })
  const timestamp = request.headers.get('timestamp')
  const signature = decodeSignature(request.headers.get('sign') ?? '')
  if (
    !timestamp ||
    !/^\d{13}$/.test(timestamp) ||
    Math.abs(Date.now() - Number(timestamp)) > maxClockSkewMs ||
    !signature ||
    !(await verifyHmac('SHA-256', secret, new TextEncoder().encode(timestamp + '\n' + secret), signature))
  ) {
    throw new HTTPException(401)
  }
  const message = messageSchema.safeParse(parseJson(await request.arrayBuffer()))
  if (!message.success) throw new HTTPException(400, { message: 'Invalid DingTalk message' })
  const { msgId, msgtype, conversationId, conversationType, senderNick, senderStaffId, createAt, isInAtList, text, content } =
    message.data
  const type = msgtype?.toLowerCase() ?? 'message'
  if (!identifier.test(type)) throw new HTTPException(400, { message: 'Invalid DingTalk message' })
  // sessionWebhook and other reply credentials are deliberately not forwarded.
  const body = JSON.stringify({
    msgtype,
    conversationId,
    conversationType,
    senderNick,
    senderStaffId,
    createAt,
    isInAtList,
    text: text?.content,
    content,
  })
  return { events: [{ key: msgId, type, text: body }], response: Response.json({}) }
}
