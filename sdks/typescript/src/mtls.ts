/**
 * Requests with a client certificate
 */

import type { Agent, AgentOptions } from 'node:https';
import type { MtlsConfig } from './types';

/** The part of `fetch` that the client uses */
export type Fetch = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body?: string;
    signal: AbortSignal;
  }
) => Promise<Response>;

/** Create a replacement for `fetch`, which can't send a client certificate in Node.js. */
export function createMtlsFetch({ cert, key, ca }: MtlsConfig): Fetch {
  let agent: Agent | undefined;

  return async (url, { method, headers, body, signal }) => {
    // A variable, so that bundlers for browsers don't look for the module
    const name = 'node:https';
    const https: typeof import('node:https') = await import(
      /* webpackIgnore: true */ /* @vite-ignore */ name
    );
    agent ??= new https.Agent({ keepAlive: true, cert, key, ca } as AgentOptions);

    return new Promise((resolve, reject) => {
      /** Fail like `fetch`, whose errors the client already knows. */
      function fail(error: Error): void {
        const failure = new Error(`fetch failed: ${error.message}`, { cause: error });
        reject(signal.aborted ? signal.reason : failure);
      }

      const request = https.request(url, { method, headers, agent, signal }, (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('error', fail);
        response.on('end', () => {
          const content = Buffer.concat(chunks);
          const status = response.statusCode;
          resolve(new Response(content.length > 0 ? content : null, { status }));
        });
      });
      request.on('error', fail);
      request.end(body);
    });
  };
}
