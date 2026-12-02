import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import express from 'express';
import {
  createProxyApp,
  parseAllowedOrigins,
  resolveBindHost,
  verifyBearerToken,
} from '../server';

async function startMockCore(handlers: {
  liveMutationsEnabled?: boolean;
  chatDelayMs?: number;
}) {
  const app = express();
  app.use(express.json());

  let upstreamAuthFailures = 0;

  app.get('/health', (req, res) => {
    if (req.headers.authorization === 'Bearer proxy-secret-token') {
      res.json({
        status: 'online',
        core: 'RA.ONE 2.0 // H.A.R.T.',
        auth_required: true,
        active_tier: 'TIER_0',
        providers: [{ name: 'gemini', configured: true, healthy: true }],
        sandbox: { ready: true },
      });
      return;
    }
    res.json({
      status: 'online',
      core: 'RA.ONE 2.0 // H.A.R.T.',
      auth_required: true,
    });
  });

  app.get('/memory', (req, res) => {
    if (req.headers.authorization !== 'Bearer proxy-secret-token') {
      upstreamAuthFailures += 1;
      res.status(401).json({ detail: 'Unauthorized' });
      return;
    }
    res.json({ status: { backend: 'sqlite', episode_count: 1 }, episodes: [{ id: 1, task_type: 'python' }] });
  });

  app.get('/runs', (_req, res) => res.json({ count: 0, runs: [] }));
  app.get('/supervisor/status', (_req, res) => res.json({ sentinel_present: false }));
  app.get('/tools/manifest', (_req, res) => res.json({ count: 1, tools: [{ name: 'run_python' }] }));
  app.get('/knowledge/quarantine', (_req, res) => res.json({ count: 0, items: [] }));
  app.post('/knowledge/:id/promote', (req, res) => res.json({ ok: true, id: req.params.id, verifier_passed: req.query.verifier_passed }));

  app.post('/mutations/:id/apply', (req, res) => {
    if (!handlers.liveMutationsEnabled) {
      res.status(403).json({ detail: 'Live mutations disabled' });
      return;
    }
    res.json({ ok: true, mutation_id: req.params.id, status: 'applied' });
  });

  app.post('/chat', async (_req, res) => {
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.write('data: {"type":"telemetry","content":"[CORE] Started"}\n\n');
    if (handlers.chatDelayMs) {
      await new Promise((r) => setTimeout(r, handlers.chatDelayMs));
    }
    res.write('data: {"type":"final","content":"Done"}\n\n');
    res.end();
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    getUpstreamAuthFailures: () => upstreamAuthFailures,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function startProxyUnderTest(coreUrl: string, token: string, opts: { rateLimitMax?: number; maxConcurrentChats?: number } = {}) {
  let currentToken = token;
  const app = await createProxyApp({
    coreUrl,
    getApiToken: () => currentToken,
    allowedOrigins: ['http://localhost:3000'],
    rateLimitMax: opts.rateLimitMax ?? 50,
    rateLimitWindowMs: 60_000,
    maxConcurrentChats: opts.maxConcurrentChats ?? 2,
    trustProxy: false,
    mountFrontend: false,
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    setToken: (next: string) => {
      currentToken = next;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test('Proxy security helpers fail closed on empty token, reject wildcard CORS, and bind 127.0.0.1 by default', () => {
  assert.equal(verifyBearerToken('Bearer anything', ''), false);
  assert.equal(verifyBearerToken('Bearer anything', undefined), false);
  assert.equal(verifyBearerToken('Bearer good-secret', 'good-secret'), true);
  assert.deepEqual(parseAllowedOrigins('*, https://app.example.com/'), ['https://app.example.com']);
  assert.equal(resolveBindHost({}), '127.0.0.1');
  assert.equal(resolveBindHost({ HOST: '0.0.0.0' }), '0.0.0.0');
});

test('Proxy enforces fail-closed Bearer auth on all protected routes, keeps unauthenticated /health minimal, and forwards 403 mutation gate', async () => {
  const core = await startMockCore({ liveMutationsEnabled: false });
  const proxy = await startProxyUnderTest(core.url, '');

  try {
    // When RA_ONE_API_TOKEN is empty, protected routes MUST fail closed with 401
    const failClosed = await fetch(`${proxy.url}/memory`, {
      headers: { Authorization: 'Bearer any-token' },
    });
    assert.equal(failClosed.status, 401);

    // Enable token
    proxy.setToken('proxy-secret-token');

    // Unauthenticated /health must return minimal info only (no providers/sandbox)
    const minHealthRes = await fetch(`${proxy.url}/health`);
    assert.equal(minHealthRes.status, 200);
    const minHealth = (await minHealthRes.json()) as Record<string, unknown>;
    assert.equal(minHealth.auth_required, true);
    assert.equal('providers' in minHealth, false);
    assert.equal('sandbox' in minHealth, false);

    // Every protected route rejects unauthenticated requests with 401 BEFORE hitting upstream
    const protectedEndpoints: Array<[string, string]> = [
      ['GET', '/memory'],
      ['GET', '/knowledge'],
      ['GET', '/knowledge/quarantine'],
      ['POST', '/knowledge/1/promote'],
      ['GET', '/tools/learned'],
      ['GET', '/tools/manifest'],
      ['GET', '/runs'],
      ['GET', '/runs/run_1'],
      ['GET', '/runs/run_1/logs'],
      ['GET', '/supervisor/status'],
      ['GET', '/mutations'],
      ['POST', '/mutations/rollback'],
      ['POST', '/mutations/mut_1/apply'],
      ['POST', '/mutations/mut_1/rollback'],
      ['GET', '/queue'],
      ['POST', '/queue/flush'],
      ['POST', '/chat'],
      ['POST', '/api/chat'],
    ];

    for (const [method, endpoint] of protectedEndpoints) {
      const resp = await fetch(`${proxy.url}${endpoint}`, {
        method,
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wrong-token' },
        body: method === 'POST' ? JSON.stringify({ message: 'test' }) : undefined,
      });
      assert.equal(resp.status, 401, `Expected 401 on ${method} ${endpoint}`);
    }
    assert.equal(core.getUpstreamAuthFailures(), 0);

    // Authenticated /health returns full upstream diagnostics
    const authHeaders = { Authorization: 'Bearer proxy-secret-token' };
    const fullHealthRes = await fetch(`${proxy.url}/health`, { headers: authHeaders });
    assert.equal(fullHealthRes.status, 200);
    const fullHealth = (await fullHealthRes.json()) as Record<string, unknown>;
    assert.ok('providers' in fullHealth);

    // Authenticated /memory and new reliability routes succeed
    const memRes = await fetch(`${proxy.url}/memory`, { headers: authHeaders });
    assert.equal(memRes.status, 200);
    for (const route of ['/runs', '/supervisor/status', '/tools/manifest', '/knowledge/quarantine']) {
      const r = await fetch(`${proxy.url}${route}`, { headers: authHeaders });
      assert.equal(r.status, 200, `Expected 200 on authenticated ${route}`);
    }
    const promRes = await fetch(`${proxy.url}/knowledge/1/promote?verifier_passed=true`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(promRes.status, 200);
    const promJson = (await promRes.json()) as Record<string, unknown>;
    assert.equal(promJson.verifier_passed, 'true');

    // Mutation apply preserves upstream 403 when live mutations are disabled
    const mutApply = await fetch(`${proxy.url}/mutations/mut_1/apply`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(mutApply.status, 403);

    // SSE /chat and /api/chat stream cleanly when authenticated
    const chatRes = await fetch(`${proxy.url}/api/chat`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: 'ping' }),
    });
    assert.equal(chatRes.status, 200);
    const sseText = await chatRes.text();
    assert.ok(sseText.includes('[CORE] Started'));
    assert.ok(sseText.includes('"type":"final"'));
  } finally {
    await proxy.close();
    await core.close();
  }
});

test('Proxy enforces strict CORS allowlist, per-IP rate limiting (anti-XFF-spoof), and /chat concurrency cap', async () => {
  const core = await startMockCore({ chatDelayMs: 120 });
  const proxy = await startProxyUnderTest(core.url, 'proxy-secret-token', {
    rateLimitMax: 5,
    maxConcurrentChats: 1,
  });

  try {
    const authHeaders = { Authorization: 'Bearer proxy-secret-token' };

    // Allowed origin receives explicit ACAO + credentials
    const allowedCors = await fetch(`${proxy.url}/health`, {
      headers: { Origin: 'http://localhost:3000' },
    });
    assert.equal(allowedCors.headers.get('access-control-allow-origin'), 'http://localhost:3000');
    assert.equal(allowedCors.headers.get('access-control-allow-credentials'), 'true');

    // Disallowed origin receives NO ACAO header
    const blockedCors = await fetch(`${proxy.url}/health`, {
      headers: { Origin: 'https://evil.attacker.example' },
    });
    assert.equal(blockedCors.headers.get('access-control-allow-origin'), null);

    // Concurrency cap: 1 concurrent /chat allowed, 2nd simultaneous /chat gets 429
    const firstChatPromise = fetch(`${proxy.url}/chat`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: 'first' }),
    });
    await new Promise((r) => setTimeout(r, 25));

    const secondChatRes = await fetch(`${proxy.url}/chat`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: 'second' }),
    });
    assert.equal(secondChatRes.status, 429);

    const firstChatRes = await firstChatPromise;
    assert.equal(firstChatRes.status, 200);
    await firstChatRes.text();

    // Per-IP rate limit (5 total max across earlier calls + spoofed X-Forwarded-For cannot bypass)
    const r5 = await fetch(`${proxy.url}/memory`, {
      headers: { ...authHeaders, 'X-Forwarded-For': '198.51.100.99' },
    });
    assert.equal(r5.status, 200);

    const r6 = await fetch(`${proxy.url}/memory`, {
      headers: { ...authHeaders, 'X-Forwarded-For': '203.0.113.77' },
    });
    assert.equal(r6.status, 429);
  } finally {
    await proxy.close();
    await core.close();
  }
});

test('Proxy trustProxy uses rightmost X-Forwarded-For hop and releases chat concurrency slot after abort', async () => {
  const core = await startMockCore({ chatDelayMs: 120 });
  const app = await createProxyApp({
    coreUrl: core.url,
    getApiToken: () => 'proxy-secret-token',
    allowedOrigins: ['http://localhost:3000'],
    rateLimitMax: 2,
    rateLimitWindowMs: 60_000,
    maxConcurrentChats: 1,
    trustProxy: true,
    mountFrontend: false,
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;
  const proxyUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const authHeaders = { Authorization: 'Bearer proxy-secret-token' };

    // Spoofing different leftmost IPs with same rightmost proxy-appended IP shares the rate limit bucket
    const ok1 = await fetch(`${proxyUrl}/memory`, {
      headers: { ...authHeaders, 'X-Forwarded-For': '198.51.100.1, 203.0.113.10' },
    });
    assert.equal(ok1.status, 200);
    const ok2 = await fetch(`${proxyUrl}/memory`, {
      headers: { ...authHeaders, 'X-Forwarded-For': '198.51.100.2, 203.0.113.10' },
    });
    assert.equal(ok2.status, 200);
    const limited = await fetch(`${proxyUrl}/memory`, {
      headers: { ...authHeaders, 'X-Forwarded-For': '198.51.100.3, 203.0.113.10' },
    });
    assert.equal(limited.status, 429);

    // Abort an active /chat and ensure concurrency slot is freed for the next /chat
    const ac = new AbortController();
    const abortedChat = fetch(`${proxyUrl}/chat`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.99' },
      body: JSON.stringify({ message: 'abort-me' }),
      signal: ac.signal,
    }).catch(() => null);
    setTimeout(() => ac.abort(), 25);
    await abortedChat;
    await new Promise((r) => setTimeout(r, 40));

    const nextChat = await fetch(`${proxyUrl}/chat`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.99' },
      body: JSON.stringify({ message: 'after-abort' }),
    });
    assert.equal(nextChat.status, 200);
    await nextChat.text();
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await core.close();
  }
});
