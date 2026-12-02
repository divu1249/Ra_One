import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';

dotenv.config();
dotenv.config({ path: '.env.local', override: false });

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface ProxyConfig {
  coreUrl?: string;
  getApiToken?: () => string;
  allowedOrigins?: string[];
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  maxConcurrentChats?: number;
  trustProxy?: boolean;
  mountFrontend?: boolean;
  fetchImpl?: typeof fetch;
}

export function resolveBindHost(env: Record<string, string | undefined> = process.env): string {
  const raw = (env.RA_ONE_BIND_HOST || env.HOST || '127.0.0.1').trim();
  return raw || '127.0.0.1';
}

export function resolveBindPort(env: Record<string, string | undefined> = process.env, fallback = 3000): number {
  const raw = (env.PORT || '').trim();
  if (!raw) return fallback;
  const parsed = Number(raw);
  if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) {
    return parsed;
  }
  return fallback;
}

export function parsePositiveInt(raw: string | undefined, fallback: number, min = 1, max = 100000): number {
  if (!raw || !raw.trim()) return fallback;
  const parsed = Number(raw.trim());
  if (!Number.isInteger(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

export function normalizeCoreUrl(raw: string | undefined): string {
  const candidate = (raw || 'http://127.0.0.1:8000').trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[^\s/]+/i.test(candidate)) {
    return 'http://127.0.0.1:8000';
  }
  return candidate;
}

export function parseAllowedOrigins(raw: string | undefined): string[] {
  if (!raw) return [];
  const origins: string[] = [];
  const seen = new Set<string>();
  for (const part of raw.split(',')) {
    const origin = part.trim().replace(/\/+$/, '');
    if (!origin || origin === '*') continue;
    if (!/^https?:\/\//i.test(origin)) continue;
    if (!seen.has(origin)) {
      seen.add(origin);
      origins.push(origin);
    }
  }
  return origins;
}

export function verifyBearerToken(authHeader: string | undefined, expectedToken: string | undefined): boolean {
  const expected = (expectedToken || '').trim();
  if (!expected || !authHeader) return false;

  const trimmed = authHeader.trim();
  const spaceIdx = trimmed.indexOf(' ');
  if (spaceIdx <= 0) return false;
  const scheme = trimmed.slice(0, spaceIdx);
  const provided = trimmed.slice(spaceIdx + 1).trim();
  if (scheme.toLowerCase() !== 'bearer' || !provided) return false;

  const providedDigest = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const expectedDigest = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(providedDigest, expectedDigest);
}

export function resolveClientIp(req: Request, trustProxy: boolean): string {
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    const raw = Array.isArray(xff) ? xff[0] : xff;
    if (raw) {
      const hops = raw
        .split(',')
        .map((part) => part.trim())
        .filter(Boolean);
      if (hops.length > 0) return hops[hops.length - 1];
    }
  }
  return req.socket?.remoteAddress || req.ip || 'unknown';
}

export class InMemoryRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly buckets = new Map<string, number[]>();
  private callCount = 0;

  constructor(maxRequests = 60, windowMs = 60_000) {
    this.maxRequests = Math.max(1, maxRequests);
    this.windowMs = Math.max(1000, windowMs);
  }

  check(key: string, now = Date.now()): { allowed: boolean; retryAfterSeconds: number } {
    const cutoff = now - this.windowMs;
    let timestamps = this.buckets.get(key);
    if (!timestamps) {
      timestamps = [];
      this.buckets.set(key, timestamps);
    }

    while (timestamps.length > 0 && timestamps[0] <= cutoff) {
      timestamps.shift();
    }

    if (timestamps.length >= this.maxRequests) {
      const oldest = timestamps[0];
      const retryAfterSeconds = Math.max(1, Math.ceil((this.windowMs - (now - oldest)) / 1000));
      return { allowed: false, retryAfterSeconds };
    }

    timestamps.push(now);
    this.callCount += 1;
    if (this.callCount % 250 === 0) {
      for (const [bucketKey, vals] of this.buckets.entries()) {
        if (vals.length === 0 || vals[vals.length - 1] <= cutoff) {
          this.buckets.delete(bucketKey);
        }
      }
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }
}

export class ConcurrencyLimiter {
  private readonly maxConcurrent: number;
  private active = 0;

  constructor(maxConcurrent = 4) {
    this.maxConcurrent = Math.max(1, maxConcurrent);
  }

  get activeCount(): number {
    return this.active;
  }

  tryAcquire(): boolean {
    if (this.active >= this.maxConcurrent) {
      return false;
    }
    this.active += 1;
    return true;
  }

  release(): void {
    if (this.active > 0) {
      this.active -= 1;
    }
  }
}

export async function createProxyApp(config: ProxyConfig = {}) {
  const coreUrl = normalizeCoreUrl(config.coreUrl ?? process.env.RA_ONE_CORE_URL);
  const getApiToken = config.getApiToken ?? (() => (process.env.RA_ONE_API_TOKEN || '').trim());
  const allowedOrigins = config.allowedOrigins ?? parseAllowedOrigins(process.env.RA_ONE_ALLOWED_ORIGINS);
  const trustProxy = config.trustProxy ?? (process.env.RA_ONE_TRUST_PROXY || 'false').trim().toLowerCase() === 'true';
  const rateLimitMax = config.rateLimitMax ?? parsePositiveInt(process.env.RA_ONE_RATE_LIMIT_REQUESTS, 60, 1, 10000);
  const rateLimitWindowMs =
    config.rateLimitWindowMs ?? parsePositiveInt(process.env.RA_ONE_RATE_LIMIT_WINDOW_SECONDS, 60, 1, 3600) * 1000;
  const maxConcurrentChats =
    config.maxConcurrentChats ?? parsePositiveInt(process.env.RA_ONE_MAX_CONCURRENT_CHATS, 4, 1, 128);
  const fetchFn = config.fetchImpl ?? globalThis.fetch;

  const rateLimiter = new InMemoryRateLimiter(rateLimitMax, rateLimitWindowMs);
  const chatLimiter = new ConcurrencyLimiter(maxConcurrentChats);

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.replace(/\/+$/, '') : '';
    if (originHeader && allowedOrigins.includes(originHeader)) {
      res.setHeader('Access-Control-Allow-Origin', originHeader);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  const enforceRateLimit = (req: Request, res: Response, next: NextFunction) => {
    const clientIp = resolveClientIp(req, trustProxy);
    const { allowed, retryAfterSeconds } = rateLimiter.check(clientIp);
    if (!allowed) {
      res.setHeader('Retry-After', String(retryAfterSeconds));
      res.status(429).json({ error: 'Rate limit exceeded.' });
      return;
    }
    next();
  };

  const requireAuth = (req: Request, res: Response, next: NextFunction) => {
    const expected = getApiToken();
    if (!verifyBearerToken(req.headers.authorization, expected)) {
      res.setHeader('WWW-Authenticate', 'Bearer');
      res.status(401).json({ error: 'Unauthorized: valid Bearer token required.' });
      return;
    }
    next();
  };

  app.get('/health', enforceRateLimit, async (req: Request, res: Response) => {
    const expected = getApiToken();
    const isAuthenticated = verifyBearerToken(req.headers.authorization, expected);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);

    try {
      const headers: Record<string, string> = {};
      if (isAuthenticated && req.headers.authorization) {
        headers.Authorization = req.headers.authorization;
      }
      const upstream = await fetchFn(`${coreUrl}/health`, {
        method: 'GET',
        headers,
        signal: controller.signal,
      });
      const text = await upstream.text();
      let data: Record<string, unknown> = {};
      try {
        data = JSON.parse(text) as Record<string, unknown>;
      } catch {
        data = {};
      }

      if (!isAuthenticated) {
        const statusValue = data.status === 'online' ? 'online' : upstream.ok ? 'degraded' : 'offline';
        res.status(upstream.ok ? 200 : 503).json({
          status: statusValue,
          core: 'RA.ONE 2.0 // H.A.R.T.',
          auth_required: true,
        });
        return;
      }

      res.status(upstream.status).json(data);
    } catch {
      if (!isAuthenticated) {
        res.status(503).json({
          status: 'offline',
          core: 'RA.ONE 2.0 // H.A.R.T.',
          auth_required: true,
        });
        return;
      }
      res.status(502).json({ error: 'Upstream ra_one_core unreachable.' });
    } finally {
      clearTimeout(timer);
    }
  });

  const proxyJson = (upstreamPathBuilder: (req: Request) => string) => {
    return async (req: Request, res: Response) => {
      const targetUrl = `${coreUrl}${upstreamPathBuilder(req)}`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 30000);

      try {
        const headers: Record<string, string> = {};
        if (req.headers.authorization) {
          headers.Authorization = req.headers.authorization;
        }
        const init: RequestInit = {
          method: req.method,
          headers,
          signal: controller.signal,
        };
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          headers['Content-Type'] = 'application/json';
          init.body = JSON.stringify(req.body ?? {});
        }

        const upstream = await fetchFn(targetUrl, init);
        const contentType = upstream.headers.get('content-type') || 'application/json';
        const bodyText = await upstream.text();
        res.status(upstream.status).setHeader('Content-Type', contentType).send(bodyText);
      } catch {
        res.status(502).json({ error: 'Upstream ra_one_core unreachable.' });
      } finally {
        clearTimeout(timer);
      }
    };
  };

  app.get('/memory', enforceRateLimit, requireAuth, proxyJson(() => '/memory'));
  app.get('/knowledge', enforceRateLimit, requireAuth, proxyJson(() => '/knowledge'));
  app.get('/knowledge/quarantine', enforceRateLimit, requireAuth, proxyJson(() => '/knowledge/quarantine'));
  app.post(
    '/knowledge/:id/promote',
    enforceRateLimit,
    requireAuth,
    proxyJson((req) => {
      const id = encodeURIComponent(String(req.params.id || ''));
      const vp = req.query.verifier_passed === 'true' ? 'true' : 'false';
      return `/knowledge/${id}/promote?verifier_passed=${vp}`;
    })
  );
  app.get('/tools/learned', enforceRateLimit, requireAuth, proxyJson(() => '/tools/learned'));
  app.get('/tools/manifest', enforceRateLimit, requireAuth, proxyJson(() => '/tools/manifest'));
  app.get('/runs', enforceRateLimit, requireAuth, proxyJson(() => '/runs'));
  app.get(
    '/runs/:id',
    enforceRateLimit,
    requireAuth,
    proxyJson((req) => `/runs/${encodeURIComponent(String(req.params.id || ''))}`)
  );
  app.get(
    '/runs/:id/logs',
    enforceRateLimit,
    requireAuth,
    proxyJson((req) => `/runs/${encodeURIComponent(String(req.params.id || ''))}/logs`)
  );
  app.get('/supervisor/status', enforceRateLimit, requireAuth, proxyJson(() => '/supervisor/status'));
  app.get('/mutations', enforceRateLimit, requireAuth, proxyJson(() => '/mutations'));
  app.post('/mutations/rollback', enforceRateLimit, requireAuth, proxyJson(() => '/mutations/rollback'));
  app.post(
    '/mutations/:id/apply',
    enforceRateLimit,
    requireAuth,
    proxyJson((req) => `/mutations/${encodeURIComponent(String(req.params.id || ''))}/apply`)
  );
  app.post(
    '/mutations/:id/rollback',
    enforceRateLimit,
    requireAuth,
    proxyJson((req) => `/mutations/${encodeURIComponent(String(req.params.id || ''))}/rollback`)
  );
  app.get('/queue', enforceRateLimit, requireAuth, proxyJson(() => '/queue'));
  app.post('/queue/flush', enforceRateLimit, requireAuth, proxyJson(() => '/queue/flush'));

  const handleChatProxy = async (req: Request, res: Response) => {
    if (!chatLimiter.tryAcquire()) {
      res.setHeader('Retry-After', '5');
      res.status(429).json({ error: 'Concurrent /chat capacity exceeded. Retry shortly.' });
      return;
    }

    const controller = new AbortController();
    const onClientClose = () => {
      if (!res.writableEnded) {
        controller.abort();
      }
    };
    res.on('close', onClientClose);

    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      };
      if (req.headers.authorization) {
        headers.Authorization = req.headers.authorization;
      }

      const upstream = await fetchFn(`${coreUrl}/chat`, {
        method: 'POST',
        headers,
        body: JSON.stringify(req.body ?? {}),
        signal: controller.signal,
      });

      if (!upstream.ok || !upstream.body) {
        const contentType = upstream.headers.get('content-type') || 'application/json';
        const errBody = await upstream.text();
        res.status(upstream.status).setHeader('Content-Type', contentType).send(errBody);
        return;
      }

      res.status(200);
      res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');

      const reader = upstream.body.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0 && !res.writableEnded) {
          res.write(Buffer.from(value));
        }
      }
      if (!res.writableEnded) {
        res.end();
      }
    } catch {
      if (!res.headersSent) {
        res.status(502).json({ error: 'Upstream ra_one_core unreachable.' });
      } else if (!res.writableEnded) {
        res.end();
      }
    } finally {
      res.off('close', onClientClose);
      chatLimiter.release();
    }
  };

  app.post('/chat', enforceRateLimit, requireAuth, handleChatProxy);
  app.post('/api/chat', enforceRateLimit, requireAuth, handleChatProxy);

  if (config.mountFrontend !== false) {
    if (process.env.NODE_ENV !== 'production') {
      const { createServer: createViteServer } = await import('vite');
      const vite = await createViteServer({
        root: path.resolve(__dirname, 'ra_one_terminal'),
        server: {
          middlewareMode: true,
          hmr: false,
          ws: false,
        },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } else {
      const distPath = path.resolve(__dirname, 'ra_one_terminal', 'dist');
      app.use(express.static(distPath));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  return app;
}

export async function startServer() {
  const host = resolveBindHost();
  const port = resolveBindPort();
  const app = await createProxyApp({ mountFrontend: true });
  return app.listen(port, host, () => {
    console.log(`Server listening on http://${host}:${port}`);
  });
}

const isMainModule =
  typeof process.argv[1] === 'string' && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMainModule) {
  startServer().catch((err) => {
    console.error('Failed to start RA.ONE 2.0 proxy server:', err);
    process.exit(1);
  });
}
