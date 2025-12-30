import { Hono } from "hono"
import { cors } from "hono/cors"
import type { AuthRequest, OAuthHelpers } from "@cloudflare/workers-oauth-provider"
import { jwtVerify, createRemoteJWKSet } from "jose"
import type { CloudflareAccessClaims, UserProps } from "./types"

export const authApp = new Hono<{ Bindings: Env & { OAUTH_PROVIDER: OAuthHelpers } }>()

// Add CORS for discovery endpoints
authApp.use(
  "/.well-known/*",
  cors({
    origin: "*",
    allowMethods: ["GET", "OPTIONS"],
    allowHeaders: ["Content-Type", "Authorization", "mcp-protocol-version"],
    maxAge: 86400,
  })
)

// OAuth discovery for protected resources (RFC 9728) - must be public (unauthenticated)
authApp.get("/.well-known/oauth-protected-resource", async (c) => {
  const origin = new URL(c.req.url).origin
  return c.json({
    resource: origin,
    authorization_servers: [origin],
  })
})

// Protected resource with service path (RFC 9728)
authApp.get("/.well-known/oauth-protected-resource/*", async (c) => {
  const origin = new URL(c.req.url).origin
  const url = new URL(c.req.url)
  const resource = `${origin}${url.pathname.replace("/.well-known/oauth-protected-resource", "")}`
  return c.json({
    resource,
    authorization_servers: [origin],
  })
})

// Validate Cloudflare Access JWT
async function validateCfAccessToken(
  token: string,
  teamDomain: string,
  aud: string
): Promise<CloudflareAccessClaims> {
  const JWKS = createRemoteJWKSet(new URL(`${teamDomain}/cdn-cgi/access/certs`))

  const { payload } = await jwtVerify(token, JWKS, {
    issuer: teamDomain,
    audience: aud,
  })

  return payload as unknown as CloudflareAccessClaims
}

// Authorization endpoint - validates CF Access JWT and issues OAuthProvider token
authApp.get("/oauth/authorize", async (c) => {
  // Get the Cloudflare Access JWT from the request header
  const cfAccessToken = c.req.header("cf-access-jwt-assertion")
  if (!cfAccessToken) {
    return c.text("Missing Cloudflare Access JWT. Ensure this endpoint is protected by Cloudflare Access.", 401)
  }

  // Parse the MCP client's auth request
  const mcpAuthRequest = await c.env.OAUTH_PROVIDER.parseAuthRequest(c.req.raw)
  if (!mcpAuthRequest.clientId) {
    return c.text("Invalid request: missing client_id", 400)
  }

  const client = await c.env.OAUTH_PROVIDER.lookupClient(mcpAuthRequest.clientId)
  if (!client) {
    return c.text("Invalid client", 400)
  }

  try {
    // Validate the Cloudflare Access JWT
    const claims = await validateCfAccessToken(
      cfAccessToken,
      c.env.CF_ACCESS_TEAM_DOMAIN,
      c.env.CF_ACCESS_AUD
    )

    // Complete authorization - issue OAuthProvider token with CF Access claims
    const { redirectTo } = await c.env.OAUTH_PROVIDER.completeAuthorization({
      metadata: {
        label: claims.name || claims.email || claims.sub,
      },
      props: {
        claims,
        cfAccessToken,
      } as UserProps,
      request: mcpAuthRequest,
      scope: mcpAuthRequest.scope,
      userId: claims.sub,
    })

    return c.redirect(redirectTo)
  } catch (error) {
    console.error("Failed to validate Cloudflare Access JWT:", error)
    return c.text("Invalid or expired Cloudflare Access token", 401)
  }
})
