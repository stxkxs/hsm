# Authentication

Clients sign in to the server with a certificate. The sections after that describe other methods: social login, passwordless authentication, and account recovery. The server doesn't offer these.

## Client Certificates

The server only accepts connections from clients with a certificate. With it, a client can sign in if it is in the list of clients.

### The list of clients

The list is a TOML file. It gives each client its namespace and its roles:

```toml
[[client]]
common_name = "payment-service"
namespace = "payments"
roles = ["operator"]

[[client]]
common_name = "payment-auditor"
namespace = "payments"
roles = ["auditor"]
```

`common_name` is the Common Name (CN) in the subject of the client's certificate. It has to be exactly the same, with the same upper and lower case. The rest of the certificate gives no rights.

`namespace` is the only namespace that the client can use. Its name has up to 255 letters, digits, `-` and `_`. It doesn't have to exist before.

`roles` has one or more of these:

| Role | May do |
|---|---|
| `admin` | Everything in its namespace. Only this role can delete keys and manage webhooks |
| `operator` | Create, rotate and use keys, and see their metadata |
| `user` | Use keys, and see their metadata |
| `auditor` | See the metadata of keys, and the audit log |

### Starting the server

| Option | Environment variable | File |
|---|---|---|
| `--tls-cert` | `HSM_TLS_CERT` | Certificate of the server |
| `--tls-key` | `HSM_TLS_KEY` | Its private key |
| `--tls-ca` | `HSM_TLS_CA` | Certificate of the authority that issues the certificates of the clients |
| `--clients-file` | `HSM_CLIENTS_FILE` | The list of clients |

The server reads the list when it starts. To add, change or lock out a client, change the file and restart the server. This ends all sessions, and the clients sign in again. If the list has a mistake, the server says so and doesn't start.

In Kubernetes, the list is in [`clients.toml`](../deploy/kubernetes/clients.toml). `kubectl apply -k deploy/kubernetes` makes a ConfigMap of it, and restarts the server if the list has changed.

### Signing in

The [SDKs](sdks.md#authentication) sign in by themselves. Without an SDK:

```bash
hsm() { curl -s --cacert ca.crt --cert client.crt --key client.key "$@"; }

TOKEN=$(hsm -X POST https://hsm.example.com:8443/auth/login | jq -r .token)
hsm -H "Authorization: Bearer $TOKEN" https://hsm.example.com:8443/keys
```

The answer to the sign-in says who the client is and how long the session lasts, in seconds:

```json
{
  "token": "...",
  "user": { "username": "payment-service", "roles": ["Operator"], "namespace": "payments" },
  "expires_at": "2027-01-15T11:30:00.123456789+00:00",
  "expires_in": 3600
}
```

A session only works over connections with the same certificate. It ends

- after one hour, or the number of seconds in `HSM_SESSION_TIMEOUT`,
- when the certificate expires,
- when the client signs out with `POST /auth/logout`, or
- when the server restarts.

A client can have 1,000 sessions at a time, for example one for each of its processes. If it signs in once more, the session that it hasn't used for the longest time ends.

If the server refuses a sign-in, the client only learns that it failed. The [audit log](audit-log.md#sign-ins-and-refused-requests) has the reason.

### What to look out for

- Whoever gets a certificate with a name in the list is this client. So use an authority that issues certificates only for clients of the HSM.
- The server doesn't know which certificates are revoked. If a private key is stolen, remove the client from the list and restart the server. Then give the client a certificate with a new name, and add this name to the list.
- A proxy in front of the server has to pass TLS connections through. If it ends them, the server sees the certificate of the proxy, and everyone behind it is the same client.
- The web console can't send a certificate yet. It only works with the development login, which release builds don't have.

## Social Login

Authenticate users via OAuth2/OIDC providers.

### Supported Providers

| Provider | Features |
|----------|----------|
| Google | email, profile, openid |
| Apple | email, name (sign in with apple) |
| GitHub | email, profile, orgs |
| Microsoft | email, profile, azure ad |
| Facebook | email, public_profile |
| Twitter | email, profile (oauth 2.0 + pkce) |
| Discord | email, identify |
| LinkedIn | email, profile |

### Configuration

```toml
[auth.social.google]
enabled = true
client_id = "your-client-id.apps.googleusercontent.com"
client_secret = "your-client-secret"
redirect_uri = "https://your-app.com/auth/callback/google"

[auth.social.github]
enabled = true
client_id = "your-github-client-id"
client_secret = "your-github-secret"
redirect_uri = "https://your-app.com/auth/callback/github"
# optional: restrict to specific orgs
allowed_orgs = ["your-org"]

[auth.social.apple]
enabled = true
client_id = "com.your-app.auth"
team_id = "your-team-id"
key_id = "your-key-id"
private_key_path = "/etc/hsm/apple-auth-key.p8"
redirect_uri = "https://your-app.com/auth/callback/apple"
```

### OAuth Flow

```
┌──────────┐     ┌─────────┐     ┌──────────┐     ┌──────────┐
│  Client  │     │   HSM   │     │ Provider │     │  Client  │
└────┬─────┘     └────┬────┘     └────┬─────┘     └────┬─────┘
     │                │               │                │
     │ GET /auth/social/google        │                │
     │───────────────►│               │                │
     │                │               │                │
     │ 302 redirect   │               │                │
     │◄───────────────│               │                │
     │                │               │                │
     │ authorize request              │                │
     │───────────────────────────────►│                │
     │                │               │                │
     │ user approves  │               │                │
     │◄───────────────────────────────│                │
     │                │               │                │
     │ callback with code             │                │
     │───────────────►│               │                │
     │                │ exchange code │                │
     │                │──────────────►│                │
     │                │               │                │
     │                │ tokens + user │                │
     │                │◄──────────────│                │
     │                │               │                │
     │ session token  │               │                │
     │◄───────────────│               │                │
     │                │               │                │
```

### API Endpoints

```bash
# initiate oauth flow
GET /auth/social/{provider}
# returns: redirect to provider

# handle callback
GET /auth/social/{provider}/callback?code=...&state=...
# returns: session token

# get user info from token
GET /auth/me
Authorization: Bearer {session_token}
```

### Example: React Integration

```typescript
// redirect to provider
const loginWithGoogle = () => {
  window.location.href = `${HSM_URL}/auth/social/google`;
};

// handle callback (in callback page)
useEffect(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token');
  if (token) {
    localStorage.setItem('hsm_token', token);
    navigate('/dashboard');
  }
}, []);
```

## Passwordless Authentication

No passwords required - authenticate via email, authenticator apps, or hardware keys.

### Magic Links

One-time login links sent via email.

```toml
[auth.passwordless.magic_link]
enabled = true
expiration_minutes = 15
rate_limit_per_hour = 5

[auth.email]
smtp_host = "smtp.sendgrid.net"
smtp_port = 587
smtp_user = "apikey"
smtp_password = "your-sendgrid-key"
from_address = "auth@your-app.com"
```

```bash
# request magic link
POST /auth/magic-link/send
{
  "email": "user@example.com"
}

# verify (from email link)
GET /auth/magic-link/verify?token=...
# returns: session token
```

### TOTP (Authenticator Apps)

Time-based one-time passwords (google authenticator, authy, etc.)

```toml
[auth.passwordless.totp]
enabled = true
issuer = "YourApp"
digits = 6
period_seconds = 30
algorithm = "sha1"  # sha1, sha256, sha512
```

```bash
# start registration
POST /auth/totp/register
{
  "user_id": "user-123"
}
# returns: { secret, qr_code_uri, backup_codes }

# verify code
POST /auth/totp/verify
{
  "user_id": "user-123",
  "code": "123456"
}
# returns: session token
```

### WebAuthn / Passkeys

FIDO2 hardware keys and platform authenticators.

```toml
[auth.passwordless.webauthn]
enabled = true
rp_id = "your-app.com"
rp_name = "Your App"
rp_origin = "https://your-app.com"
attestation = "none"  # none, indirect, direct
user_verification = "preferred"  # required, preferred, discouraged
```

```bash
# start registration
POST /auth/webauthn/register/start
{
  "user_id": "user-123",
  "user_name": "alice@example.com"
}
# returns: PublicKeyCredentialCreationOptions

# complete registration
POST /auth/webauthn/register/finish
{
  "user_id": "user-123",
  "credential": { /* from navigator.credentials.create() */ }
}

# start authentication
POST /auth/webauthn/authenticate/start
{
  "user_id": "user-123"
}
# returns: PublicKeyCredentialRequestOptions

# complete authentication
POST /auth/webauthn/authenticate/finish
{
  "user_id": "user-123",
  "credential": { /* from navigator.credentials.get() */ }
}
# returns: session token
```

### Example: WebAuthn Registration (JavaScript)

```javascript
// start registration
const options = await fetch('/auth/webauthn/register/start', {
  method: 'POST',
  body: JSON.stringify({ user_id: userId, user_name: email }),
}).then(r => r.json());

// create credential
const credential = await navigator.credentials.create({
  publicKey: {
    ...options,
    challenge: base64ToBuffer(options.challenge),
    user: {
      ...options.user,
      id: base64ToBuffer(options.user.id),
    },
  },
});

// finish registration
await fetch('/auth/webauthn/register/finish', {
  method: 'POST',
  body: JSON.stringify({
    user_id: userId,
    credential: {
      id: credential.id,
      rawId: bufferToBase64(credential.rawId),
      response: {
        clientDataJSON: bufferToBase64(credential.response.clientDataJSON),
        attestationObject: bufferToBase64(credential.response.attestationObject),
      },
      type: credential.type,
    },
  }),
});
```

## Account Recovery

Multiple recovery methods for when users lose access.

### Email Recovery

```toml
[auth.recovery.email]
enabled = true
code_length = 8
expiration_minutes = 60
rate_limit_per_day = 3
```

```bash
# request recovery
POST /auth/recovery/email/initiate
{
  "email": "user@example.com"
}

# verify code (from email)
POST /auth/recovery/email/verify
{
  "email": "user@example.com",
  "code": "ABC12345"
}

# complete recovery (set new credentials)
POST /auth/recovery/complete
{
  "recovery_token": "...",
  "new_credential": { /* totp secret, webauthn, etc */ }
}
```

### SMS Recovery

```toml
[auth.recovery.sms]
enabled = true
code_length = 6
expiration_minutes = 10
rate_limit_per_day = 3

[auth.sms]
provider = "twilio"
account_sid = "your-account-sid"
auth_token = "your-auth-token"
from_number = "+15551234567"
```

### Backup Codes

Generated at registration, single-use.

```bash
# generate backup codes (during setup)
POST /auth/backup-codes/generate
{
  "user_id": "user-123"
}
# returns: { codes: ["XXXX-XXXX-XXXX", ...] }  # 12 codes

# use backup code
POST /auth/backup-codes/verify
{
  "user_id": "user-123",
  "code": "XXXX-XXXX-XXXX"
}
# returns: session token (code is now invalidated)

# check remaining codes
GET /auth/backup-codes/remaining?user_id=user-123
# returns: { remaining: 11 }
```

### Social Recovery

Require approval from trusted guardians.

```toml
[auth.recovery.social]
enabled = true
min_guardians = 3
required_approvals = 2
request_expiration_hours = 72
```

```bash
# add guardians (during setup)
POST /auth/guardians/add
{
  "user_id": "user-123",
  "guardian": {
    "name": "Alice",
    "email": "alice@example.com"
  }
}

# initiate recovery
POST /auth/recovery/social/initiate
{
  "user_id": "user-123"
}
# notifies all guardians

# guardian approves
POST /auth/recovery/social/approve
{
  "recovery_id": "...",
  "guardian_id": "...",
  "approval_code": "..."  # from email
}

# check status
GET /auth/recovery/social/status?recovery_id=...
# returns: { approvals: 2, required: 2, status: "approved" }

# complete when enough approvals
POST /auth/recovery/complete
{
  "recovery_token": "..."
}
```

### Time-Locked Recovery

Automatic recovery after a delay (allows user to cancel if compromised).

```toml
[auth.recovery.time_locked]
enabled = true
delay_hours = 72
notification_intervals_hours = [0, 24, 48, 71]
```

```bash
# initiate time-locked recovery
POST /auth/recovery/time-locked/initiate
{
  "user_id": "user-123"
}
# returns: { recovery_id, release_at: "2024-01-18T10:00:00Z" }

# cancel (if user regains access)
POST /auth/recovery/time-locked/cancel
{
  "recovery_id": "...",
  "cancellation_code": "..."  # from notification email
}

# complete after delay
POST /auth/recovery/complete
{
  "recovery_token": "..."
}
```

## Security Best Practices

### Rate Limiting

All auth endpoints are rate-limited by default:

| Endpoint | Limit |
|----------|-------|
| Magic link send | 5/hour per email |
| TOTP verify | 5/minute per user |
| Recovery initiate | 3/day per user |
| Password attempts | 5/minute per user |

### Audit Logging

All authentication events are logged:

```bash
GET /audit?event_type=authentication&actor=user-123
```

Events include:
- Login success/failure
- Recovery initiated/completed/cancelled
- Guardian added/removed
- Credential registered/revoked

### Session Management

```toml
[auth.session]
token_lifetime_hours = 24
refresh_enabled = true
refresh_lifetime_days = 30
max_sessions_per_user = 10
```

```bash
# list active sessions
GET /auth/sessions
Authorization: Bearer {token}

# revoke session
DELETE /auth/sessions/{session_id}

# revoke all sessions
DELETE /auth/sessions
```

### Multi-Factor Authentication

Require multiple factors for sensitive operations:

```toml
[auth.mfa]
required_for = ["key_export", "key_delete", "settings_change"]
```

```bash
# operation requiring MFA
POST /keys/{id}/export
Authorization: Bearer {token}
X-MFA-Code: 123456  # TOTP code
```
