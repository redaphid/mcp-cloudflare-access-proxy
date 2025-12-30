// Cloudflare Access JWT claims
export type CloudflareAccessClaims = {
  aud: string[] // Application audience
  email: string // User's email
  exp: number // Expiration time
  iat: number // Issued at time
  nbf: number // Not before time
  iss: string // Issuer (team domain)
  type: string // Token type (app)
  identity_nonce: string
  sub: string // Subject (user ID)
  device_id?: string
  country?: string
  name?: string
  groups?: string[] // Access groups
  custom?: Record<string, unknown> // Custom SAML/OIDC claims
}

// User properties stored in OAuthProvider JWT
export type UserProps = {
  claims: CloudflareAccessClaims
  cfAccessToken: string // The original CF Access JWT for forwarding
}
