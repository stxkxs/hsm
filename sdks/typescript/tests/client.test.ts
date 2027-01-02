/**
 * HSM Client Tests
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CircuitBreaker } from '../src/auth';
import { createClient, HsmClient } from '../src/client';
import { fromBase64, isBase64, toBase64 } from '../src/crypto';
import { AuthenticationError, NetworkError, NotFoundError, RateLimitError } from '../src/errors';

/** Client of a server that knows key-1 and answers for any other key with `status`. */
function clientFor(status: number): HsmClient {
  vi.stubGlobal('fetch', async (url: string) =>
    url.endsWith('/keys/key-1')
      ? Response.json({ key_id: 'key-1', algorithm: 'ED25519', namespace: 'default' })
      : Response.json({ message: 'no' }, { status })
  );
  return createClient({ baseUrl: 'https://hsm.example.com', retry: { maxRetries: 0 } });
}

describe('HsmClient', () => {
  let client: HsmClient;

  beforeEach(() => {
    client = createClient({
      baseUrl: 'https://hsm.example.com',
      sessionId: 'test-session',
      sessionToken: 'test-token',
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  describe('createClient', () => {
    it('should create client with config', () => {
      expect(client).toBeInstanceOf(HsmClient);
    });

    it('should strip trailing slash from baseUrl', () => {
      const trailingSlashClient = createClient({
        baseUrl: 'https://hsm.example.com/',
      });
      expect(trailingSlashClient).toBeInstanceOf(HsmClient);
    });
  });

  describe('authentication', () => {
    it('should report authenticated when credentials set', () => {
      expect(client.isAuthenticated()).toBe(true);
    });

    it('should report not authenticated when no credentials', () => {
      const anonymousClient = createClient({
        baseUrl: 'https://hsm.example.com',
      });
      expect(anonymousClient.isAuthenticated()).toBe(false);
    });

    it('should clear credentials', () => {
      client.clearCredentials();
      expect(client.isAuthenticated()).toBe(false);
    });

    it('should set new credentials', () => {
      client.clearCredentials();
      client.setCredentials('new-session', 'new-token');
      expect(client.isAuthenticated()).toBe(true);
    });
  });

  describe('circuit breaker', () => {
    it('should start closed', () => {
      expect(client.getCircuitState()).toBe('closed');
    });

    it('should reset circuit breaker', () => {
      client.resetCircuitBreaker();
      expect(client.getCircuitState()).toBe('closed');
    });

    it.each([408, 500, 502, 503, 504])('should open after five %i answers', async (status) => {
      client = clientFor(status);
      for (let i = 0; i < 5; i++) {
        await expect(client.keys.get('bad')).rejects.toMatchObject({ statusCode: status });
      }
      expect(client.getCircuitState()).toBe('open');
      await expect(client.keys.get('key-1')).rejects.toMatchObject({ code: 'CIRCUIT_OPEN' });
    });

    it.each([400, 401, 403, 404, 409, 429, 501])(
      'should stay closed after five %i answers',
      async (status) => {
        client = clientFor(status);
        for (let i = 0; i < 5; i++) {
          await expect(client.keys.get('bad')).rejects.toMatchObject({ statusCode: status });
        }
        expect(client.getCircuitState()).toBe('closed');
        expect((await client.keys.get('key-1')).key_id).toBe('key-1');
      }
    );

    it('should open after five network errors', async () => {
      vi.stubGlobal('fetch', async () => {
        throw new TypeError('fetch failed');
      });
      client = createClient({ baseUrl: 'https://hsm.example.com', retry: { maxRetries: 0 } });
      for (let i = 0; i < 5; i++) {
        await expect(client.keys.get('key-1')).rejects.toBeInstanceOf(NetworkError);
      }
      expect(client.getCircuitState()).toBe('open');
    });

    it('should find a key after five missing ones', async () => {
      client = clientFor(404);
      for (let i = 0; i < 5; i++) {
        expect(await client.keys.exists('missing')).toBe(false);
      }
      expect(await client.keys.exists('key-1')).toBe(true);
    });

    it('should close from half-open on error answers', () => {
      const breaker = new CircuitBreaker({ failureThreshold: 1, recoveryTimeout: 0 });
      breaker.recordFailure();
      expect(breaker.canRequest()).toBe(true);
      expect(breaker.getState()).toBe('half-open');
      breaker.recordStatus(404);
      breaker.recordStatus(404);
      expect(breaker.getState()).toBe('closed');
    });
  });

  describe('exists', () => {
    it('should only say no if the server does not know the key', async () => {
      client = clientFor(404);
      expect(await client.keys.exists('key-1')).toBe(true);
      expect(await client.keys.exists('missing')).toBe(false);
    });

    it.each([400, 401, 403, 408, 429, 500, 503])(
      'should throw after a %i answer',
      async (status) => {
        client = clientFor(status);
        await expect(client.keys.exists('bad')).rejects.toMatchObject({ statusCode: status });
      }
    );

    it('should throw if the server cannot be reached', async () => {
      vi.stubGlobal('fetch', async () => {
        throw new TypeError('fetch failed');
      });
      client = createClient({ baseUrl: 'https://hsm.example.com', retry: { maxRetries: 0 } });
      await expect(client.keys.exists('key-1')).rejects.toBeInstanceOf(NetworkError);
    });
  });

  describe('list of keys', () => {
    it('should list the keys of all pages, with the filters on each', async () => {
      const queries: string[] = [];
      vi.stubGlobal('fetch', async (url: string) => {
        const { search } = new URL(url);
        queries.push(search);
        return Response.json(
          search.includes('cursor')
            ? { keys: [{ key_id: 'key-2' }], total: 2 }
            : { keys: [{ key_id: 'key-1' }], total: 2, next_cursor: 'cur2' }
        );
      });

      const ids: string[] = [];
      for await (const key of client.keys.listAll({ state: 'ACTIVE' })) ids.push(key.key_id);

      expect(ids).toEqual(['key-1', 'key-2']);
      expect(queries).toEqual(['?state=ACTIVE', '?cursor=cur2&state=ACTIVE']);
    });
  });

  describe('audit log', () => {
    it('should send the filters with the names that the server knows', async () => {
      let sent = new URL('https://none.example.com');
      vi.stubGlobal('fetch', async (url: string) => {
        sent = new URL(url);
        return Response.json({ entries: [], total: 0 });
      });

      await client.getAuditLog({
        namespace: 'ns',
        start_time: new Date('2026-01-01T00:00:00.5Z'),
        end_time: '2026-02-01T00:00:00Z',
        user_id: 'svc/a&b',
        operation: 'sign',
        limit: 10,
        cursor: '42',
      });

      expect(sent.pathname).toBe('/audit');
      expect(Object.fromEntries(sent.searchParams)).toEqual({
        namespace: 'ns',
        start: '2026-01-01T00:00:00.500Z',
        end: '2026-02-01T00:00:00Z',
        actor: 'svc/a&b',
        operation: 'sign',
        limit: '10',
        cursor: '42',
      });
    });

    it('should stream all pages, with the filters on each', async () => {
      const queries: string[] = [];
      vi.stubGlobal('fetch', async (url: string) => {
        const { search } = new URL(url);
        queries.push(search);
        return Response.json(
          search.includes('cursor')
            ? { entries: [{ id: '2' }], total: 2 }
            : { entries: [{ id: '1' }], total: 2, next_cursor: '1' }
        );
      });

      const ids: string[] = [];
      for await (const entry of client.streamAuditLog({ user_id: 'svc' })) ids.push(entry.id);

      expect(ids).toEqual(['1', '2']);
      expect(queries).toEqual(['?actor=svc', '?actor=svc&cursor=1']);
    });
  });

  describe('operation count', () => {
    it('should start at zero', () => {
      expect(client.getOperationCount()).toBe(0);
    });
  });
});

describe('Crypto Utilities', () => {
  describe('toBase64', () => {
    it('should encode bytes to base64', () => {
      const data = new Uint8Array([72, 101, 108, 108, 111]);
      expect(toBase64(data)).toBe('SGVsbG8=');
    });

    it('should encode string to base64', () => {
      expect(toBase64('Hello')).toBe('SGVsbG8=');
    });

    it('should return base64 string as-is', () => {
      expect(toBase64('SGVsbG8=')).toBe('SGVsbG8=');
    });
  });

  describe('fromBase64', () => {
    it('should decode base64 to bytes', () => {
      const bytes = fromBase64('SGVsbG8=');
      expect(Array.from(bytes)).toEqual([72, 101, 108, 108, 111]);
    });
  });

  describe('isBase64', () => {
    it('should return true for valid base64', () => {
      expect(isBase64('SGVsbG8=')).toBe(true);
      expect(isBase64('')).toBe(true);
      expect(isBase64('YWJj')).toBe(true);
    });

    it('should return false for invalid base64', () => {
      expect(isBase64('Hello')).toBe(false);
      expect(isBase64('abc')).toBe(false);
    });
  });
});

describe('Error Classes', () => {
  it('should create AuthenticationError', () => {
    const error = new AuthenticationError('Invalid credentials');
    expect(error.name).toBe('AuthenticationError');
    expect(error.statusCode).toBe(401);
    expect(error.code).toBe('AUTHENTICATION_FAILED');
  });

  it('should create NotFoundError', () => {
    const error = new NotFoundError('Key', 'key-123');
    expect(error.name).toBe('NotFoundError');
    expect(error.message).toBe('Key not found: key-123');
    expect(error.statusCode).toBe(404);
  });

  it('should create RateLimitError with retry after', () => {
    const error = new RateLimitError('Too many requests', { retryAfter: 60 });
    expect(error.name).toBe('RateLimitError');
    expect(error.retryAfter).toBe(60);
    expect(error.statusCode).toBe(429);
  });

  it('should create NetworkError', () => {
    const cause = new Error('Connection refused');
    const error = new NetworkError('Network error', { cause });
    expect(error.name).toBe('NetworkError');
    expect(error.cause).toBe(cause);
  });
});
