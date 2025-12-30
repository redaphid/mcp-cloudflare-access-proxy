# MCP Cloudflare Access OAuth Proxy

An OAuth 2.1 authentication proxy for MCP (Model Context Protocol) servers, using Cloudflare Access OIDC for authentication.

## How It Works

1. MCP client calls `/oauth/authorize` to start authentication
2. User is redirected to **Cloudflare Access** for login (SSO, email OTP, etc.)
3. CF Access redirects back with an authorization code
4. Proxy exchanges the code for tokens via CF Access OIDC
5. OAuthProvider issues its own token containing the user's claims
6. Authenticated `/api/:service/*` requests are forwarded to `https://:service.loqwai.workers.dev/*` with CF Access service token headers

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
| `/oauth/authorize` | Authorization endpoint (redirects to CF Access) |
| `/oauth/callback` | Callback from CF Access OIDC |
| `/oauth/token` | Token endpoint |
| `/api/:service/*` | Authenticated requests forwarded to workers |

## Setup

### Prerequisites

- Cloudflare account with Workers and Access enabled
- Domain configured in Cloudflare (for custom domain)

### 1. Create a CF Access OIDC Application

1. Go to **Cloudflare Dashboard** → **Zero Trust** → **Access** → **Applications**
2. Click **Add an application** → **SaaS**
3. Configure the application:
   - **Application type**: OIDC
   - **Name**: MCP OAuth Proxy (or your preferred name)
   - **App Launcher visibility**: Hide if desired
4. Under **OIDC Settings**:
   - **Redirect URLs**: Add `https://your-domain.com/oauth/callback`
   - Enable **Proof Key for Code Exchange (PKCE)**
5. Copy the **Client ID** and **Client Secret**
6. Configure access policies (who can authenticate)

### 2. Create a CF Access Service Token

For accessing protected downstream workers:

1. Go to **Zero Trust** → **Access** → **Service Auth** → **Service Tokens**
2. Click **Create Service Token**
3. Copy the **Client ID** and **Client Secret**

### 3. Deploy

```bash
pnpm install
npx wrangler deploy
```

### 4. Configure Secrets

```bash
# CF Access OIDC app credentials (for user authentication)
wrangler secret put CF_ACCESS_TEAM_DOMAIN  # e.g., https://myteam.cloudflareaccess.com
wrangler secret put CF_ACCESS_OIDC_CLIENT_ID
wrangler secret put CF_ACCESS_OIDC_CLIENT_SECRET

# Service token for accessing protected downstream workers
wrangler secret put CF_ACCESS_SERVICE_TOKEN_ID
wrangler secret put CF_ACCESS_SERVICE_TOKEN_SECRET
```

## Development

```bash
# Create .dev.vars with your secrets for local development
cat > .dev.vars << 'EOF'
CF_ACCESS_TEAM_DOMAIN=https://myteam.cloudflareaccess.com
CF_ACCESS_OIDC_CLIENT_ID=your-client-id
CF_ACCESS_OIDC_CLIENT_SECRET=your-client-secret
CF_ACCESS_SERVICE_TOKEN_ID=your-service-token-id.access
CF_ACCESS_SERVICE_TOKEN_SECRET=your-service-token-secret
EOF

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
| `CF_ACCESS_TEAM_DOMAIN` | Your Cloudflare Access team domain (e.g., `https://myteam.cloudflareaccess.com`) |
| `CF_ACCESS_OIDC_CLIENT_ID` | OIDC application Client ID |
| `CF_ACCESS_OIDC_CLIENT_SECRET` | OIDC application Client Secret |
| `CF_ACCESS_SERVICE_TOKEN_ID` | Service token Client ID for downstream workers |
| `CF_ACCESS_SERVICE_TOKEN_SECRET` | Service token Client Secret |

## Security Features

- **PKCE**: Proof Key for Code Exchange prevents authorization code interception
- **State parameter**: Prevents CSRF attacks
- **HttpOnly cookies**: Session state stored securely
- **Service name validation**: Only alphanumeric characters and hyphens allowed

## License

MIT
