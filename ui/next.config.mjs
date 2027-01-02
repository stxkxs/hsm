import { PHASE_DEVELOPMENT_SERVER } from "next/constants.js";

/**
 * `next dev` passes the requests of the console on to an HSM server. `next build` makes plain
 * files in `out/`. The HSM server delivers these itself, at /console: that way, it sees the
 * client certificate of the browser.
 *
 * @type {(phase: string) => import('next').NextConfig}
 */
const nextConfig = (phase) =>
  phase === PHASE_DEVELOPMENT_SERVER
    ? {
        async rewrites() {
          return [
            {
              source: "/api/hsm/:path*",
              destination: `${process.env.HSM_API_URL || "http://localhost:8443"}/:path*`,
            },
          ];
        },
      }
    : { output: "export", basePath: "/console" };

export default nextConfig;
