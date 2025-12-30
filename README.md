# MCP Cloudflare Access OAuth Proxy

An OAuth 2.1 authentication proxy for MCP (Model Context Protocol) servers, using Cloudflare Access for authentication.

## How It Works

1. User authenticates via **Cloudflare Access** (configured on the proxy domain)
2. MCP client calls `/oauth/authorize` with the `Cf-Access-Jwt-Assertion` header
3. Proxy validates the JWT against Cloudflare's JWKS endpoint
4. OAuthProvider issues its own token containing the CF Access claims
5. Authenticated `/api/:service/*` requests are forwarded to `https://:service.loqwai.workers.dev/*` with CF Access service token headers

## URL Pattern

```
https://mcp-proxy.hypnodroid.com/api/:service/*
  → https://:service.loqwai.workers.dev/*
```

### Example

To access `https://mcp-memory.loqwai.workers.dev/project/coding-philosophy/mcp`:

```
https://mcp-proxy.hypnodroid.com/api/mcp-memory/project/coding-philosophy/mcp
```

## OAuth Endpoints

| Endpoint | Description |
|----------|-------------|
| `/.well-known/oauth-protected-resource` | RFC 9728 protected resource discovery |
| `/oauth/register` | Dynamic client registration |
| `/oauth/authorize` | Authorization endpoint (requires CF Access) |
| `/oauth/token` | Token endpoint |
| `/api/:service/*` | Authenticated requests forwarded to workers |

## Setup

### Prerequisites

- Cloudflare account with Workers and Access enabled
- Domain configured in Cloudflare (for custom domain)

### Deploy

```bash
pnpm install
npx wrangler deploy
```

### Configure Secrets

```bash
# Cloudflare Access configuration (for validating incoming requests)
wrangler secret put CF_ACCESS_TEAM_DOMAIN  # e.g., https://myteam.cloudflareaccess.com
wrangler secret put CF_ACCESS_AUD          # Application Audience tag

# Service token for accessing protected downstream workers
wrangler secret put CF_ACCESS_CLIENT_ID
wrangler secret put CF_ACCESS_CLIENT_SECRET
```

### Enable Cloudflare Access

1. Go to **Cloudflare Dashboard** → **Workers & Pages** → **mcp-cloudflare-access-oauth-proxy**
2. **Settings** → **Domains & Routes**
3. Click **Enable Cloudflare Access** on your domain
4. Configure access policies (who can authenticate)

## Development

```bash
# Local development
pnpm dev

# Type checking
pnpm typecheck

# Regenerate Cloudflare types
pnpm cf-typegen
```

## Configuration

Environment variables (set via `wrangler secret`):

| Variable | Description |
|----------|-------------|
| `CF_ACCESS_TEAM_DOMAIN` | Your Cloudflare Access team domain |
| `CF_ACCESS_AUD` | Application Audience (AUD) tag |
| `CF_ACCESS_CLIENT_ID` | Service token client ID for downstream workers |
| `CF_ACCESS_CLIENT_SECRET` | Service token client secret |

## License

MIT
