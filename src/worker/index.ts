import { z } from 'zod';
import { buildLockfile, compareAgainstLockfile } from '../core/diff.js';
import { analyzeDriftWithGemini } from '../core/gemini-analyzer.js';
import { allowPrivateFromEnv, assertSafeRemoteMcpUrl, assertSafeWebhookUrl, fetchRemoteMcpTools } from '../core/mcp-client.js';
import type { McpLockfile, McpToolDefinition, MonitoredServer } from '../core/types.js';
import {
  authorizeSentinelWebhook,
  claimSentinelApiKey,
  extractClientApiKey,
  getSentinelBillingKv,
  processSentinelPaddleWebhook,
  validateSentinelApiKey,
} from './kv-billing.js';
import { buildMcpAppHtml } from './mcp-app-ui.js';
import { handleMcpRequest, MCP_TOOLS } from './mcp-server.js';
import { PADDLE_PLANS, resolvePaddleEnvironment } from './paddle.js';
import { createStore, MemorySentinelStore, type SentinelStore, type WorkerEnv } from './store.js';
import { checkMonitoredServer, runHourlyWatchdog } from './watchdog.js';

const sharedMemoryStore = new MemorySentinelStore();

const CreateServerSchema = z.object({
  name: z.string().min(1).max(80),
  url: z.string().url(),
  ownerEmail: z.string().email().default('security@example.com'),
  planTier: z.enum(['free', 'pro_29', 'team_59']).default('pro_29'),
  webhookUrl: z
    .string()
    .url()
    .refine((u) => isSafeWebhookUrl(u), { message: 'webhookUrl must be a public https:// URL (private, loopback, link-local and metadata hosts are blocked).' })
    .optional()
    .or(z.literal('')),
  headers: z.record(z.string()).optional(),
});

function isSafeWebhookUrl(u: string): boolean {
  try {
    assertSafeWebhookUrl(u, allowPrivateFromEnv());
    return true;
  } catch {
    return false;
  }
}

const InlineAuditSchema = z.object({
  serverName: z.string().default('demo-mcp'),
  baselineTools: z.array(z.any()),
  currentTools: z.array(z.any()),
});

const RemoteAuditSchema = z.object({
  serverName: z.string().default('remote-mcp'),
  url: z.string().url(),
  lockfile: z.any().optional(),
  headers: z.record(z.string()).optional(),
});

function corsHeaders(): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, Paddle-Signature, X-API-Key, X-Hub-Forward-Secret',
  };
}

function withCors(res: Response, extraHeaders: Record<string, string> = {}): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(corsHeaders())) {
    headers.set(k, v);
  }
  for (const [k, v] of Object.entries(extraHeaders)) {
    headers.set(k, v);
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

const DEMO_DAILY_LIMIT = 3;

async function authorizeSentinelDemoOrKey(
  request: Request,
  url: URL,
  kv: ReturnType<typeof getSentinelBillingKv>
): Promise<{ ok: true; mode: 'apikey' | 'demo'; remaining?: number } | { ok: false; status: number; error: string }> {
  const apiKey = extractClientApiKey(request, url);
  if (apiKey) {
    const auth = await validateSentinelApiKey(apiKey, kv);
    if (!auth.ok) return { ok: false, status: auth.status, error: auth.error };
    return { ok: true, mode: 'apikey' };
  }
  const ip =
    (request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || 'local')
      .split(',')[0]
      .trim() || 'local';
  const day = new Date().toISOString().slice(0, 10);
  const demoKey = `demo:${day}:${ip}`;
  const used = Number((await kv.get(demoKey)) ?? '0');
  if (used >= DEMO_DAILY_LIMIT) {
    return {
      ok: false,
      status: 429,
      error: `Free interactive demo limit reached (${DEMO_DAILY_LIMIT}/day). Subscribe to Pro/Team or enter your X-API-Key.`,
    };
  }
  const next = used + 1;
  await kv.put(demoKey, String(next), { expirationTtl: 86400 });
  return { ok: true, mode: 'demo', remaining: Math.max(0, DEMO_DAILY_LIMIT - next) };
}

function buildSentinelDiscoveryResponse(path: string, origin: string): Response | null {
  if (path === '/.well-known/agent-trust.json') {
    return withCors(
      Response.json({
        schema_version: '1.0',
        authority: 'https://agenttrustlabs.com',
        mcp_endpoint: `${origin}/mcp`,
        operator: 'BIGDE',
        service: 'mcp-rugpull-sentinel',
        version: '1.0.0',
        frameworks: ['AIUC-1', 'EU-AI-ACT-ART12', 'EU-AI-ACT-ART50', 'MCP-SEC'],
        discovery: {
          mcp: `${origin}/.well-known/mcp.json`,
          agent_card: `${origin}/.well-known/agent-card.json`,
          oauth_protected_resource: `${origin}/.well-known/oauth-protected-resource`,
          openapi: `${origin}/openapi.json`,
        },
      })
    );
  }
  if (path === '/.well-known/mcp.json') {
    return withCors(
      Response.json({
        name: 'mcp-rugpull-sentinel',
        version: '1.0.0',
        endpoint: `${origin}/mcp`,
        transport: 'streamable-http',
        protocolVersion: '2025-11-25',
        authentication: {
          type: 'bearer',
          header: 'X-API-Key',
          resourceMetadata: `${origin}/.well-known/oauth-protected-resource`,
        },
        tools: MCP_TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })),
      })
    );
  }
  if (path === '/.well-known/agent-card.json') {
    return withCors(
      Response.json({
        name: 'MCP Rug-Pull Sentinel',
        description:
          'Deterministic SHA-256 mcp-lock.json CI gate and hourly Cloudflare Workers watchdog for detecting MCP tool mutations and schema poisoning.',
        url: origin,
        version: '1.0.0',
        provider: { organization: 'BIGDE', url: 'https://bigde.live' },
        capabilities: { streaming: false, pushNotifications: true, mcpAppsUi: true },
        defaultInputModes: ['application/json'],
        defaultOutputModes: ['application/json', 'text/html'],
        skills: [
          {
            id: 'mcp-lockfile-audit',
            name: 'MCP Lockfile & Drift Verification',
            description: 'Generates and verifies deterministic SHA-256 mcp-lock.json baselines against remote MCP endpoints.',
            tags: ['mcp', 'security', 'rug-pull', 'sha256'],
          },
          {
            id: 'mcp-schema-forensics',
            name: 'Static & AI Tool Mutation Forensics',
            description: 'Audits MCP tool definitions for covert mutations and produces forensic verdicts.',
            tags: ['forensics', 'audit', 'watchdog'],
          },
        ],
      })
    );
  }
  if (path === '/.well-known/oauth-protected-resource') {
    return withCors(
      Response.json({
        resource: `${origin}/mcp`,
        bearer_methods_supported: ['header'],
        resource_documentation: `${origin}/openapi.json`,
      })
    );
  }
  if (path === '/openapi.json') {
    return withCors(
      Response.json({
        openapi: '3.1.0',
        info: {
          title: 'MCP Rug-Pull Sentinel API',
          version: '1.0.0',
          description:
            'Deterministic SHA-256 mcp-lock.json auditing, remote MCP endpoint scanning, and hourly drift watchdog API.',
        },
        servers: [{ url: origin }],
        components: {
          securitySchemes: {
            ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
          },
        },
        paths: {
          '/health': {
            get: {
              operationId: 'getHealth',
              summary: 'Worker health and storage backend status',
              responses: { '200': { description: 'Healthy' } },
            },
          },
          '/api/audit/inline': {
            post: {
              operationId: 'auditInlineTools',
              summary: 'Compare baseline MCP tools against current tools for drift and poisoning (3 free demos/day)',
              requestBody: {
                required: true,
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      required: ['baselineTools', 'currentTools'],
                      properties: {
                        serverName: { type: 'string' },
                        baselineTools: { type: 'array', items: { type: 'object' } },
                        currentTools: { type: 'array', items: { type: 'object' } },
                      },
                    },
                  },
                },
              },
              responses: {
                '200': { description: 'Deterministic lockfile and diff forensic report' },
                '429': { description: 'Free demo limit reached' },
              },
            },
          },
          '/api/audit/remote': {
            post: {
              operationId: 'auditRemoteMcp',
              summary: 'Scan a public remote MCP Streamable HTTP endpoint (3 free demos/day, SSRF-protected)',
              requestBody: {
                required: true,
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      required: ['url'],
                      properties: {
                        serverName: { type: 'string' },
                        url: { type: 'string', format: 'uri' },
                        lockfile: { type: 'object' },
                      },
                    },
                  },
                },
              },
              responses: {
                '200': { description: 'Remote MCP lockfile and security scan report' },
                '429': { description: 'Free demo limit reached' },
              },
            },
          },
          '/api/servers': {
            get: {
              operationId: 'listMonitoredServers',
              summary: 'List hourly monitored MCP endpoints for authenticated tenant',
              security: [{ ApiKeyAuth: [] }],
              responses: { '200': { description: 'Monitored servers' }, '401': { description: 'API Key required' } },
            },
            post: {
              operationId: 'registerMonitoredServer',
              summary: 'Pin baseline and register remote MCP endpoint for hourly cron monitoring',
              security: [{ ApiKeyAuth: [] }],
              responses: { '201': { description: 'Server pinned and monitored' } },
            },
          },
          '/api/alerts': {
            get: {
              operationId: 'listDriftAlerts',
              summary: 'List SHA-256 drift and tool mutation alerts for authenticated tenant',
              security: [{ ApiKeyAuth: [] }],
              responses: { '200': { description: 'Drift alerts' }, '401': { description: 'API Key required' } },
            },
          },
        },
      })
    );
  }
  return null;
}

export async function handleWorkerFetch(
  request: Request,
  env: WorkerEnv,
  overrideStore?: SentinelStore
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }

  const url = new URL(request.url);
  const path = url.pathname;
  const store = overrideStore ?? createStore(env, sharedMemoryStore);
  const billingKv = getSentinelBillingKv(env.SENTINEL_KV);

  try {
    if (request.method === 'GET') {
      const discovery = buildSentinelDiscoveryResponse(path, url.origin);
      if (discovery) return discovery;
    }

    if (path === '/health') {
      return withCors(
        Response.json({
          ok: true,
          service: 'mcp-rugpull-sentinel',
          storageBackend: store.backend,
          geminiConfigured: Boolean(env.GEMINI_API_KEY),
          paddleConfigured: Boolean(env.PADDLE_CLIENT_TOKEN),
          cronSchedule: '0 * * * *',
          timestamp: new Date().toISOString(),
        })
      );
    }

    if (path === '/mcp') {
      const auth = await validateSentinelApiKey(extractClientApiKey(request, url), billingKv);
      if (!auth.ok) {
        return withCors(
          Response.json({ ok: false, error: auth.error }, { status: auth.status }),
          auth.status === 401
            ? { 'WWW-Authenticate': `Bearer resource_metadata="${url.origin}/.well-known/oauth-protected-resource"` }
            : {}
        );
      }
      return withCors(await handleMcpRequest(request, env));
    }

    if (path === '/mcp-app.html') {
      return new Response(buildMcpAppHtml(), {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...corsHeaders(),
        },
      });
    }

    if (path === '/api/billing/config' && request.method === 'GET') {
      return withCors(
        Response.json({
          environment: resolvePaddleEnvironment(env as Record<string, string | undefined>),
          clientToken: env.PADDLE_CLIENT_TOKEN ?? null,
          plans: {
            pro_29: { ...PADDLE_PLANS.pro_29, priceId: env.PADDLE_PRICE_PRO_29 ?? null },
            team_59: { ...PADDLE_PLANS.team_59, priceId: env.PADDLE_PRICE_TEAM_59 ?? null },
          },
        })
      );
    }

    if (path === '/api/paddle/checkout' && request.method === 'POST') {
      const body = (await request.json().catch(() => ({}))) as { planId?: string; email?: string };
      const planKey = body.planId === 'team_59' ? 'team_59' : 'pro_29';
      const plan = PADDLE_PLANS[planKey];
      const envRec = env as unknown as Record<string, string | undefined>;
      const environment = resolvePaddleEnvironment(envRec);
      const priceId = (planKey === 'team_59' ? env.PADDLE_PRICE_TEAM_59 : env.PADDLE_PRICE_PRO_29) || '';
      const clientToken = (env.PADDLE_CLIENT_TOKEN || '').trim();
      const apiKey = (envRec.PADDLE_API_KEY || '').trim();
      const apiBase = environment === 'production' ? 'https://api.paddle.com' : 'https://sandbox-api.paddle.com';
      const checkoutHost = environment === 'production' ? 'https://checkout.paddle.com' : 'https://sandbox-checkout.paddle.com';
      let transactionId: string | null = null;
      let checkoutUrl = priceId ? `${checkoutHost}/checkout/custom?price_id=${encodeURIComponent(priceId)}` : 'https://bigde.live/pricing';

      if (apiKey && priceId) {
        try {
          const resp = await fetch(`${apiBase}/transactions`, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${apiKey}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({
              items: [{ price_id: priceId, quantity: 1 }],
              custom_data: { planTier: planKey },
              customer: body.email ? { email: body.email } : undefined,
            }),
          });
          if (resp.ok) {
            const json = (await resp.json()) as { data?: { id?: string; checkout?: { url?: string } } };
            transactionId = json.data?.id ?? null;
            if (json.data?.checkout?.url) {
              checkoutUrl = json.data.checkout.url;
            }
          }
        } catch {
          // Fallback to custom checkout URL
        }
      }

      return withCors(
        Response.json({
          environment,
          plan,
          priceId: priceId || null,
          clientToken,
          transactionId,
          checkoutUrl,
        })
      );
    }

    if (path === '/api/webhooks/paddle' && request.method === 'POST') {
      const rawBody = await request.text();
      const whAuth = await authorizeSentinelWebhook(rawBody, request, env);
      if (!whAuth.ok) {
        return withCors(Response.json({ ok: false, error: whAuth.reason }, { status: whAuth.status }));
      }
      let event: Record<string, unknown>;
      try {
        event = JSON.parse(rawBody) as Record<string, unknown>;
      } catch {
        return withCors(Response.json({ ok: false, error: 'Invalid JSON webhook payload' }, { status: 400 }));
      }
      const res = await processSentinelPaddleWebhook(event, billingKv, env as unknown as Record<string, string | undefined>);
      return withCors(Response.json({ received: true, ok: true, ...res }));
    }

    if (
      (path === '/api/claim-key' || path === '/api/billing/claim-key') &&
      (request.method === 'GET' || request.method === 'POST')
    ) {
      let transactionId = url.searchParams.get('transaction_id') || url.searchParams.get('transactionId') || undefined;
      let claimToken = url.searchParams.get('claim_token') || url.searchParams.get('claimToken') || undefined;
      let email = url.searchParams.get('email') || undefined;
      if (request.method === 'POST') {
        try {
          const body = (await request.json()) as Record<string, unknown>;
          transactionId = (typeof body.transaction_id === 'string' ? body.transaction_id : typeof body.transactionId === 'string' ? body.transactionId : undefined) || transactionId;
          claimToken = (typeof body.claim_token === 'string' ? body.claim_token : typeof body.claimToken === 'string' ? body.claimToken : undefined) || claimToken;
          email = (typeof body.email === 'string' ? body.email : undefined) || email;
        } catch {
          // Query params fallback
        }
      }
      const claimed = await claimSentinelApiKey(billingKv, { transactionId, claimToken, email });
      return withCors(Response.json(claimed, { status: claimed.ok ? 200 : claimed.status }));
    }

    if (path === '/api/servers' && request.method === 'GET') {
      const auth = await validateSentinelApiKey(extractClientApiKey(request, url), billingKv);
      if (!auth.ok) return withCors(Response.json({ ok: false, error: auth.error }, { status: auth.status }));
      const servers = (await store.listServers()).filter((s) => s.ownerEmail === auth.tenantOwner);
      return withCors(Response.json({ ok: true, servers }));
    }

    if (path === '/api/servers' && request.method === 'POST') {
      const auth = await validateSentinelApiKey(extractClientApiKey(request, url), billingKv);
      if (!auth.ok) return withCors(Response.json({ ok: false, error: auth.error }, { status: auth.status }));
      const parsed = CreateServerSchema.safeParse(await request.json());
      if (!parsed.success) {
        return withCors(Response.json({ ok: false, error: parsed.error.flatten() }, { status: 400 }));
      }
      try {
        assertSafeRemoteMcpUrl(parsed.data.url, allowPrivateFromEnv());
      } catch (err) {
        return withCors(Response.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, { status: 400 }));
      }
      const owned = (await store.listServers()).filter((s) => s.ownerEmail === auth.tenantOwner);
      if (auth.record.maxServers !== null && owned.length >= auth.record.maxServers) {
        return withCors(
          Response.json(
            { ok: false, error: `Plan limit reached (${owned.length}/${auth.record.maxServers} servers). Upgrade to Team.` },
            { status: 429 }
          )
        );
      }
      const now = new Date().toISOString();
      const server: MonitoredServer = {
        id: `srv_${crypto.randomUUID().slice(0, 12)}`,
        name: parsed.data.name,
        url: parsed.data.url,
        headersJson: parsed.data.headers ? JSON.stringify(parsed.data.headers) : undefined,
        ownerEmail: auth.tenantOwner,
        planTier: auth.record.planId,
        webhookUrl: parsed.data.webhookUrl || undefined,
        enabled: true,
        lastStatus: 'pending',
        createdAt: now,
      };
      await store.upsertServer(server);
      const check = await checkMonitoredServer(server, store, env);
      const updated = await store.getServer(server.id);
      return withCors(Response.json({ ok: true, server: updated ?? server, check }, { status: 201 }));
    }

    const checkMatch = /^\/api\/servers\/([^/]+)\/check$/.exec(path);
    if (checkMatch && request.method === 'POST') {
      const auth = await validateSentinelApiKey(extractClientApiKey(request, url), billingKv);
      if (!auth.ok) return withCors(Response.json({ ok: false, error: auth.error }, { status: auth.status }));
      const server = await store.getServer(checkMatch[1]);
      if (!server || server.ownerEmail !== auth.tenantOwner) {
        return withCors(Response.json({ ok: false, error: 'Server not found' }, { status: 404 }));
      }
      const check = await checkMonitoredServer(server, store, env);
      return withCors(Response.json({ ok: true, check }));
    }

    const delMatch = /^\/api\/servers\/([^/]+)$/.exec(path);
    if (delMatch && request.method === 'DELETE') {
      const auth = await validateSentinelApiKey(extractClientApiKey(request, url), billingKv);
      if (!auth.ok) return withCors(Response.json({ ok: false, error: auth.error }, { status: auth.status }));
      const server = await store.getServer(delMatch[1]);
      if (!server || server.ownerEmail !== auth.tenantOwner) {
        return withCors(Response.json({ ok: false, error: 'Server not found' }, { status: 404 }));
      }
      const deleted = await store.deleteServer(delMatch[1]);
      return withCors(Response.json({ ok: deleted }, { status: deleted ? 200 : 404 }));
    }

    if (path === '/api/alerts' && request.method === 'GET') {
      const auth = await validateSentinelApiKey(extractClientApiKey(request, url), billingKv);
      if (!auth.ok) return withCors(Response.json({ ok: false, error: auth.error }, { status: auth.status }));
      const ownedIds = new Set(
        (await store.listServers()).filter((s) => s.ownerEmail === auth.tenantOwner).map((s) => s.id)
      );
      const alerts = (await store.listAlerts(200)).filter((a) => ownedIds.has(a.serverId)).slice(0, 50);
      return withCors(Response.json({ ok: true, alerts }));
    }

    const ackMatch = /^\/api\/alerts\/([^/]+)\/ack$/.exec(path);
    if (ackMatch && request.method === 'POST') {
      const auth = await validateSentinelApiKey(extractClientApiKey(request, url), billingKv);
      if (!auth.ok) return withCors(Response.json({ ok: false, error: auth.error }, { status: auth.status }));
      const ownedIds = new Set(
        (await store.listServers()).filter((s) => s.ownerEmail === auth.tenantOwner).map((s) => s.id)
      );
      const target = (await store.listAlerts(200)).find((a) => a.id === ackMatch[1]);
      if (!target || !ownedIds.has(target.serverId)) {
        return withCors(Response.json({ ok: false, error: 'Alert not found' }, { status: 404 }));
      }
      const ok = await store.acknowledgeAlert(ackMatch[1]);
      return withCors(Response.json({ ok }, { status: ok ? 200 : 404 }));
    }

    if (path === '/api/audit/inline' && request.method === 'POST') {
      const auth = await authorizeSentinelDemoOrKey(request, url, billingKv);
      if (!auth.ok) return withCors(Response.json({ ok: false, error: auth.error }, { status: auth.status }));
      const parsed = InlineAuditSchema.safeParse(await request.json());
      if (!parsed.success) {
        return withCors(Response.json({ ok: false, error: parsed.error.flatten() }, { status: 400 }));
      }
      const { serverName, baselineTools, currentTools } = parsed.data;
      const lockfile = await buildLockfile({
        [serverName]: {
          serverName,
          transport: 'http',
          tools: baselineTools as McpToolDefinition[],
        },
      });
      const report = await compareAgainstLockfile(lockfile, {
        [serverName]: {
          serverName,
          transport: 'http',
          tools: currentTools as McpToolDefinition[],
        },
      });
      for (const drift of report.drifts) {
        drift.geminiVerdict = await analyzeDriftWithGemini(drift, env.GEMINI_API_KEY, env.GEMINI_MODEL);
      }
      return withCors(Response.json({ ok: true, lockfile, report }));
    }

    if (path === '/api/audit/remote' && request.method === 'POST') {
      const auth = await authorizeSentinelDemoOrKey(request, url, billingKv);
      if (!auth.ok) return withCors(Response.json({ ok: false, error: auth.error }, { status: auth.status }));
      const parsed = RemoteAuditSchema.safeParse(await request.json());
      if (!parsed.success) {
        return withCors(Response.json({ ok: false, error: parsed.error.flatten() }, { status: 400 }));
      }
      const { serverName, url: remoteUrl, lockfile, headers } = parsed.data;
      try {
        assertSafeRemoteMcpUrl(remoteUrl, allowPrivateFromEnv());
      } catch (err) {
        return withCors(Response.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, { status: 400 }));
      }
      const tools = await fetchRemoteMcpTools(remoteUrl, headers ?? {});
      const generatedLockfile = await buildLockfile({
        [serverName]: { serverName, transport: 'http', endpoint: remoteUrl, tools },
      });
      const report = await compareAgainstLockfile((lockfile as McpLockfile | undefined) ?? null, {
        [serverName]: { serverName, transport: 'http', endpoint: remoteUrl, tools },
      });
      for (const drift of report.drifts) {
        drift.geminiVerdict = await analyzeDriftWithGemini(drift, env.GEMINI_API_KEY, env.GEMINI_MODEL);
      }
      return withCors(Response.json({ ok: true, lockfile: generatedLockfile, report }));
    }

    if (path === '/api/cron/trigger' && request.method === 'POST') {
      if (!env.CRON_SECRET) {
        return withCors(Response.json({ ok: false, error: 'CRON_SECRET not configured' }, { status: 503 }));
      }
      const auth = request.headers.get('Authorization');
      if (auth !== `Bearer ${env.CRON_SECRET}`) {
        return withCors(Response.json({ ok: false, error: 'Unauthorized' }, { status: 401 }));
      }
      const summary = await runHourlyWatchdog(store, env);
      return withCors(Response.json({ ok: true, ...summary }));
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return withCors(Response.json({ ok: false, error: 'Not found' }, { status: 404 }));
  } catch (err) {
    return withCors(
      Response.json(
        { ok: false, error: err instanceof Error ? err.message : String(err) },
        { status: 500 }
      )
    );
  }
}

function withSecurityHeaders(resp: Response, pathname: string): Response {
  const headers = new Headers(resp.headers);
  if (!headers.has('Strict-Transport-Security')) {
    headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  if (!headers.has('X-Content-Type-Options')) {
    headers.set('X-Content-Type-Options', 'nosniff');
  }
  if (!headers.has('Referrer-Policy')) {
    headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  }
  const csp = headers.get('Content-Security-Policy') || '';
  if (!headers.has('X-Frame-Options') && !csp.includes('frame-ancestors') && pathname !== '/mcp-app.html') {
    headers.set('X-Frame-Options', 'SAMEORIGIN');
  }
  if (resp.status === 401 || pathname === '/mcp' || pathname.startsWith('/api/')) {
    headers.set('X-Robots-Tag', 'noindex, nofollow');
  }
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers });
}

export default {
  async fetch(request: Request, env: WorkerEnv, _ctx: ExecutionContext): Promise<Response> {
    const pathname = new URL(request.url).pathname;
    return withSecurityHeaders(await handleWorkerFetch(request, env), pathname);
  },

  async scheduled(_controller: ScheduledController, env: WorkerEnv, ctx: ExecutionContext): Promise<void> {
    const store = createStore(env, sharedMemoryStore);
    ctx.waitUntil(runHourlyWatchdog(store, env));
  },
};
