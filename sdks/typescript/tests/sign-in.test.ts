/**
 * The sign-in with a client certificate, against a server with mutual TLS
 */

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AuthenticationError,
  createClient,
  type HsmClient,
  type HsmClientConfig,
  NetworkError,
  TimeoutError,
} from '../src';

interface Credentials {
  cert: Buffer;
  key: Buffer;
}

let folder: string;
let server: Credentials;
let client: Credentials;

/** Create a certificate that is valid for one day, and its key. */
function createCredentials(name: string): Credentials {
  const command =
    'req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost ' +
    `-addext subjectAltName=DNS:localhost -keyout ${name}.key -out ${name}.crt`;
  execFileSync('openssl', command.split(' '), { cwd: folder, stdio: 'pipe' });
  return {
    cert: readFileSync(join(folder, `${name}.crt`)),
    key: readFileSync(join(folder, `${name}.key`)),
  };
}

beforeAll(() => {
  folder = mkdtempSync(join(tmpdir(), 'hsm-client-'));
  server = createCredentials('server');
  client = createCredentials('client');
});

afterAll(() => {
  rmSync(folder, { recursive: true });
});

describe('sign-in with a client certificate', () => {
  /** What the server has been asked for, with the sessions */
  let requests: string[];
  let sessions: number;
  let valid: Set<string>;
  let knowsTheClient: boolean;
  let hsm: Server;

  beforeEach(async () => {
    requests = [];
    sessions = 0;
    valid = new Set();
    knowsTheClient = true;
    const options = { ...server, ca: client.cert, requestCert: true, rejectUnauthorized: true };
    hsm = createServer(options, (request, response) => {
      const { method, url, headers } = request;
      requests.push(`${method} ${url} ${headers.authorization}`);
      function answer(status: number, body?: unknown): void {
        response.writeHead(status).end(body === undefined ? undefined : JSON.stringify(body));
      }

      if (url === '/health') {
        answer(200, { status: 'ok' });
      } else if (url === '/auth/login' && knowsTheClient) {
        sessions++;
        const token = `session-${sessions}:secret`;
        valid.add(`Bearer ${token}`);
        answer(200, { token, expires_in: 3600 });
      } else if (!valid.has(headers.authorization ?? '')) {
        answer(401, { error: 'AUTH_FAILED', message: 'Authentication failed' });
      } else if (method === 'DELETE') {
        answer(204);
      } else if (method === 'POST') {
        let body = '';
        request.on('data', (chunk) => {
          body += chunk;
        });
        request.on('end', () => answer(200, { signature: JSON.parse(body).data }));
      } else if (url !== '/keys/slow') {
        answer(200, { keys: [], total: 0 });
      }
    });
    await new Promise<void>((resolve) => hsm.listen(0, 'localhost', resolve));
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    hsm.closeAllConnections();
    await new Promise((resolve) => hsm.close(resolve));
  });

  function connect(options?: Partial<HsmClientConfig>): HsmClient {
    return createClient({
      baseUrl: `https://localhost:${(hsm.address() as AddressInfo).port}`,
      mtls: { ...client, ca: server.cert },
      retry: { maxRetries: 0 },
      ...options,
    });
  }

  it('happens before the first request', async () => {
    const hsmClient = connect();
    expect(hsmClient.isAuthenticated()).toBe(false);
    await hsmClient.health();
    await hsmClient.listKeys();
    expect(await hsmClient.sign('key-1', { data: 'Hello' })).toEqual({ signature: 'SGVsbG8=' });
    await hsmClient.deleteKey('key-1');
    expect(hsmClient.isAuthenticated()).toBe(true);
    expect(requests).toEqual([
      'GET /health undefined',
      'POST /auth/login undefined',
      'GET /keys Bearer session-1:secret',
      'POST /keys/key-1/sign Bearer session-1:secret',
      'DELETE /keys/key-1 Bearer session-1:secret',
    ]);
  });

  it('happens once for requests at the same time', async () => {
    const hsmClient = connect();
    await Promise.all(Array.from({ length: 10 }, () => hsmClient.listKeys()));
    expect(sessions).toBe(1);
    valid.clear();
    await Promise.all(Array.from({ length: 10 }, () => hsmClient.listKeys()));
    expect(sessions).toBe(2);
  });

  it('happens again before the session ends', async () => {
    const clock = vi.spyOn(performance, 'now');
    const hsmClient = connect();
    for (const [seconds, expected] of [
      [1000, 1],
      [4239, 1],
      [4240, 2],
      [7479, 2],
      [7480, 3],
    ] as const) {
      clock.mockReturnValue(seconds * 1000);
      await hsmClient.listKeys();
      expect(sessions, `after ${seconds} seconds`).toBe(expected);
    }
  });

  it('happens again if the server forgets the session', async () => {
    const hsmClient = connect({ sessionId: 'old', sessionToken: 'secret' });
    await hsmClient.listKeys();
    valid.clear();
    await hsmClient.listKeys();
    expect(requests).toEqual([
      'GET /keys Bearer old:secret',
      'POST /auth/login undefined',
      'GET /keys Bearer session-1:secret',
      'GET /keys Bearer session-1:secret',
      'POST /auth/login undefined',
      'GET /keys Bearer session-2:secret',
    ]);
  });

  it('happens only once more if the server refuses the new session too', async () => {
    valid.add = () => valid;
    await expect(connect().listKeys()).rejects.toThrow(AuthenticationError);
    expect(requests).toEqual([
      'POST /auth/login undefined',
      'GET /keys Bearer session-1:secret',
      'POST /auth/login undefined',
      'GET /keys Bearer session-2:secret',
    ]);
  });

  it('fails the request if the server refuses it', async () => {
    knowsTheClient = false;
    const hsmClient = connect();
    await expect(hsmClient.listKeys()).rejects.toThrow(AuthenticationError);
    expect(hsmClient.isAuthenticated()).toBe(false);
    expect(requests).toEqual(['POST /auth/login undefined']);
  });

  it('needs the certificates of the right server and client', async () => {
    const wrongServer = { ...client, ca: client.cert };
    for (const mtls of [wrongServer, client]) {
      const request = connect({ mtls }).listKeys();
      await expect(request).rejects.toThrow(/^fetch failed: .*certificate/);
      await expect(request).rejects.toThrow(NetworkError);
    }
    const request = connect({ mtls: { ...server, ca: server.cert } }).listKeys();
    await expect(request).rejects.toThrow(NetworkError);
    expect(requests).toEqual([]);
  });

  it('has the time limit of every request', async () => {
    const hsmClient = connect({ timeout: 300 });
    await expect(hsmClient.getKey('slow')).rejects.toThrow(TimeoutError);
  });

  it('needs https', () => {
    for (const baseUrl of ['http://localhost', 'localhost']) {
      expect(() => connect({ baseUrl })).toThrow('mtls needs a baseUrl with https://');
    }
  });
});
