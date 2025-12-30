import OAuthProvider from "@cloudflare/workers-oauth-provider"
import { authApp } from "./auth"
import { WorkerEntrypoint } from "cloudflare:workers"
import type { UserProps } from "./types"

// Dispatch handler - receives authenticated requests with props
// Routes /api/:service/* to https://:service.loqwai.workers.dev/*
export class DispatchHandler extends WorkerEntrypoint<Env, UserProps> {
  async fetch(request: Request) {
    const url = new URL(request.url)

    // Extract the CF Access token from props (injected by OAuthProvider)
    const cfAccessToken = this.ctx.props?.cfAccessToken
    const email = this.ctx.props?.claims?.email
    const sub = this.ctx.props?.claims?.sub

    if (!cfAccessToken) {
      console.error("No CF Access token found in props", { email, sub })
      return new Response("Internal authentication error", { status: 500 })
    }

    // Parse path: /api/:service/* -> service and remaining path
    const pathWithoutApi = url.pathname.replace(/^\/api\/?/, "")
    const pathParts = pathWithoutApi.split("/").filter((s) => s)

    if (pathParts.length < 1) {
      return new Response("Bad Request: Missing service name. Use /api/:service/*", { status: 400 })
    }

    const service = pathParts[0]
    const targetPath = `/${pathParts.slice(1).join("/")}`

    // Clone headers and add CF Access service token for downstream services
    const headers = new Headers(request.headers)
    headers.set("CF-Access-Client-Id", this.env.CF_ACCESS_CLIENT_ID)
    headers.set("CF-Access-Client-Secret", this.env.CF_ACCESS_CLIENT_SECRET)

    // Route to https://:service.loqwai.workers.dev/*
    const targetUrl = `https://${service}.loqwai.workers.dev${targetPath}${url.search}`

    console.log("Forwarding authenticated request", {
      email,
      service,
      targetUrl,
    })

    return fetch(targetUrl, {
      method: request.method,
      headers,
      body: request.body,
    })
  }
}

// Export OAuthProvider as the default handler
export default new OAuthProvider({
  authorizeEndpoint: "/oauth/authorize",
  tokenEndpoint: "/oauth/token",
  clientRegistrationEndpoint: "/oauth/register",
  // API routes use /api/* prefix for authenticated requests
  apiRoute: "/api",
  // API handler - reference to exported WorkerEntrypoint class
  apiHandler: DispatchHandler,
  // OAuth UI endpoints handled by authApp
  // @ts-expect-error - type mismatch but works
  defaultHandler: authApp,
})
