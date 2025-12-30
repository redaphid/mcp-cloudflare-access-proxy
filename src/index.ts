import OAuthProvider from "@cloudflare/workers-oauth-provider"
import { Hono } from "hono"
import { cors } from "hono/cors"
import { getCookie, setCookie } from "hono/cookie"
import { WorkerEntrypoint } from "cloudflare:workers"
import * as oauth from "oauth4webapi"

// Props stored in the OAuthProvider token
type UserProps = {
  claims: Record<string, unknown>
  tokenSet: {
    accessToken: string
    accessTokenTTL?: number
    idToken?: string
  }
}

type CfAccessAuthRequest = {
  mcpAuthRequest: any
  codeVerifier: string
  codeChallenge: string
  nonce: string
  state: string
}

// Dispatch handler - receives authenticated requests with props
// Routes /api/:service/* to https://:service.loqwai.workers.dev/*
export class DispatchHandler extends WorkerEntrypoint<Env, UserProps> {
  async fetch(request: Request) {
    const url = new URL(request.url)
    const email = this.ctx.props?.claims?.email as string | undefined
    const sub = this.ctx.props?.claims?.sub as string | undefined

    if (!this.ctx.props) {
      console.error("No props found", { email, sub })
      return new Response("Internal authentication error", { status: 500 })
    }

    // Parse path: /api/:service/* -> service and remaining path
    const pathWithoutApi = url.pathname.replace(/^\/api\/?/, "")
    const pathParts = pathWithoutApi.split("/").filter((s) => s)

    if (pathParts.length < 1) {
      return new Response("Bad Request: Missing service name. Use /api/:service/*", { status: 400 })
    }

    const service = pathParts[0]

    // Validate service name to prevent URL injection
    if (!/^[a-zA-Z0-9-]+$/.test(service)) {
      return new Response("Bad Request: Invalid service name", { status: 400 })
    }

    const targetPath = `/${pathParts.slice(1).join("/")}`

    // Add CF Access service token for downstream services
    const headers = new Headers(request.headers)
    headers.set("CF-Access-Client-Id", this.env.CF_ACCESS_SERVICE_TOKEN_ID)
    headers.set("CF-Access-Client-Secret", this.env.CF_ACCESS_SERVICE_TOKEN_SECRET)

    // Route to https://:service.loqwai.workers.dev/*
    const targetUrl = `https://${service}.loqwai.workers.dev${targetPath}${url.search}`

    console.log("Forwarding authenticated request", { email, service, targetUrl })

    return fetch(targetUrl, {
      method: request.method,
      headers,
      body: request.body,
    })
  }
}

// Auth app handles OAuth flow, delegating to CF Access OIDC
const authApp = new Hono<{ Bindings: Env & { OAUTH_PROVIDER: any } }>()

// CORS for discovery endpoints
authApp.use("/.well-known/*", cors({
  origin: "*",
  allowMethods: ["GET", "OPTIONS"],
  allowHeaders: ["Content-Type", "Authorization", "mcp-protocol-version"],
  maxAge: 86400,
}))

// OAuth discovery for protected resources (RFC 9728)
authApp.get("/.well-known/oauth-protected-resource", async (c) => {
  const origin = new URL(c.req.url).origin
  return c.json({
    resource: origin,
    authorization_servers: [origin],
  })
})

authApp.get("/.well-known/oauth-protected-resource/*", async (c) => {
  const origin = new URL(c.req.url).origin
  const url = new URL(c.req.url)
  const resource = `${origin}${url.pathname.replace("/.well-known/oauth-protected-resource", "")}`
  return c.json({ resource, authorization_servers: [origin] })
})

// CF Access OIDC configuration (manual since it doesn't support standard discovery)
function getCfAccessOidcEndpoints(env: Env) {
  const issuer = `${env.CF_ACCESS_TEAM_DOMAIN}/cdn-cgi/access/sso/oidc/${env.CF_ACCESS_OIDC_CLIENT_ID}`
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorization`,
    token_endpoint: `${issuer}/token`,
    jwks_uri: `${env.CF_ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`,
  }
}

// Authorization endpoint - redirects to CF Access OIDC
authApp.get("/oauth/authorize", async (c) => {
  const mcpAuthRequest = await c.env.OAUTH_PROVIDER.parseAuthRequest(c.req.raw)
  if (!mcpAuthRequest.clientId) {
    return c.text("Invalid request: missing client_id", 400)
  }

  const client = await c.env.OAUTH_PROVIDER.lookupClient(mcpAuthRequest.clientId)
  if (!client) {
    return c.text("Invalid client", 400)
  }

  // Generate PKCE and state
  const codeVerifier = oauth.generateRandomCodeVerifier()
  const codeChallenge = await oauth.calculatePKCECodeChallenge(codeVerifier)
  const state = oauth.generateRandomState()
  const nonce = oauth.generateRandomNonce()

  const authRequest: CfAccessAuthRequest = {
    mcpAuthRequest,
    codeVerifier,
    codeChallenge,
    nonce,
    state,
  }

  // Store in cookie (callback will return to same domain)
  const cookieName = `cf_access_req_${state}`
  const isLocalhost = new URL(c.req.url).hostname === "localhost"
  setCookie(c, cookieName, btoa(JSON.stringify(authRequest)), {
    httpOnly: true,
    maxAge: 60 * 60,
    path: "/",
    sameSite: "lax",
    secure: !isLocalhost,
  })

  // Dynamic callback URL based on request origin
  const callbackUrl = new URL("/oauth/callback", c.req.url).href
  const oidc = getCfAccessOidcEndpoints(c.env)

  const authUrl = new URL(oidc.authorization_endpoint)
  authUrl.searchParams.set("client_id", c.env.CF_ACCESS_OIDC_CLIENT_ID)
  authUrl.searchParams.set("redirect_uri", callbackUrl)
  authUrl.searchParams.set("response_type", "code")
  authUrl.searchParams.set("scope", "openid email profile")
  authUrl.searchParams.set("code_challenge", codeChallenge)
  authUrl.searchParams.set("code_challenge_method", "S256")
  authUrl.searchParams.set("nonce", nonce)
  authUrl.searchParams.set("state", state)

  console.log("Redirecting to CF Access", { authUrl: authUrl.href, callbackUrl })

  return c.redirect(authUrl.href)
})

// Callback from CF Access OIDC
authApp.get("/oauth/callback", async (c) => {
  const stateParam = c.req.query("state")
  const code = c.req.query("code")
  const error = c.req.query("error")
  const errorDescription = c.req.query("error_description")

  if (error) {
    console.error("CF Access error:", error, errorDescription)
    return c.text(`Authentication failed: ${error} - ${errorDescription}`, 400)
  }

  if (!stateParam || !code) {
    return c.text("Missing state or code", 400)
  }

  // Retrieve state from cookie
  const cookieName = `cf_access_req_${stateParam}`
  const authRequestCookie = getCookie(c, cookieName)
  if (!authRequestCookie) {
    return c.text("Invalid transaction state or session expired", 400)
  }

  const authRequest = JSON.parse(atob(authRequestCookie)) as CfAccessAuthRequest

  // Clear transaction cookie
  setCookie(c, cookieName, "", {
    maxAge: 0,
    path: "/",
  })

  // Exchange code for tokens with CF Access
  const oidc = getCfAccessOidcEndpoints(c.env)
  const callbackUrl = new URL("/oauth/callback", c.req.url).href

  console.log("Token exchange:", { tokenEndpoint: oidc.token_endpoint, callbackUrl })

  let tokenResponse: Response
  try {
    tokenResponse = await fetch(oidc.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: c.env.CF_ACCESS_OIDC_CLIENT_ID,
        client_secret: c.env.CF_ACCESS_OIDC_CLIENT_SECRET,
        code,
        redirect_uri: callbackUrl,
        code_verifier: authRequest.codeVerifier,
      }),
    })
  } catch (fetchError) {
    console.error("Fetch error during token exchange:", fetchError)
    return c.text(`Authentication failed: fetch error - ${fetchError}`, 500)
  }

  if (!tokenResponse.ok) {
    const errorText = await tokenResponse.text()
    console.error("Token exchange failed:", tokenResponse.status, errorText)
    return c.text(`Authentication failed: ${errorText}`, 401)
  }

  const tokens = await tokenResponse.json() as { access_token: string; id_token?: string; expires_in?: number }

  // Decode ID token to get claims
  const idTokenParts = tokens.id_token?.split(".") || []
  let claims: Record<string, unknown> = {}

  if (idTokenParts.length === 3) {
    try {
      claims = JSON.parse(atob(idTokenParts[1]))
    } catch (e) {
      console.error("Failed to decode ID token:", e)
    }
  }

  const email = claims.email || "unknown"
  const sub = claims.sub || "unknown"

  console.log("Authentication successful", { email, sub })

  // Complete MCP OAuth flow
  const { redirectTo } = await c.env.OAUTH_PROVIDER.completeAuthorization({
    metadata: { label: email as string },
    props: {
      claims,
      tokenSet: {
        accessToken: tokens.access_token,
        accessTokenTTL: tokens.expires_in || 86400,
        idToken: tokens.id_token,
      },
    } as UserProps,
    request: authRequest.mcpAuthRequest,
    scope: authRequest.mcpAuthRequest.scope,
    userId: sub as string,
  })

  return c.redirect(redirectTo)
})

// Export OAuthProvider as the default handler
export default new OAuthProvider({
  authorizeEndpoint: "/oauth/authorize",
  tokenEndpoint: "/oauth/token",
  clientRegistrationEndpoint: "/oauth/register",
  apiRoute: "/api",
  apiHandler: DispatchHandler,
  // @ts-expect-error - type mismatch but works
  defaultHandler: authApp,
})
