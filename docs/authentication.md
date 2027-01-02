# Authentication

Clients sign in to the server with a certificate. The server offers no other method, such as a password or the account of another provider.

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
| `--console-dir` | `HSM_CONSOLE_DIR` | The folder with the [web console](#the-web-console). Without it, the server has none |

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

### The web console

People can use the HSM in a browser, at the address `/console` of the server. They sign in with a client certificate too. So each person has their own entry in the list of clients, with their own role, and the audit log shows who did what.

The container image has the console in `/usr/share/hsm/console`, and the settings in `deploy/kubernetes` turn it on. Without the image, build it and give the server its folder:

```bash
(cd ui && npm ci && npm run build)
export HSM_CONSOLE_DIR=ui/out
```

Each person needs their certificate in the browser:

1. Issue a certificate for them, as for any other client, and add its name to the list. Use an ECDSA or RSA key, because browsers may refuse an Ed25519 key.
2. Put the certificate and its private key into one file. This command asks for a new password, which protects the file:

   ```bash
   openssl pkcs12 -export -in alice.crt -inkey alice.key -name "HSM (alice)" -out alice.p12
   ```

   OpenSSL 3 needs the option `-legacy` if the file is for macOS 14 or older.

3. Import the file into the browser, or into the system's store for certificates. Then delete it.
4. Open `https://hsm.example.com:8443/console` and choose the certificate. Then click on "Sign in with certificate".

If the browser shows an error instead of the sign-in page, it has no certificate from the authority in `--tls-ca`, or you took more than ten seconds to choose one. In this case, load the page again. If the browser warns about the connection, it doesn't trust the certificate of the server, or this certificate has another host name.

In Kubernetes, the service can only be reached from inside the cluster. To use the console from your computer, run `kubectl port-forward -n hsm-system service/hsm-server 8443` and open `https://localhost:8443/console`. The certificate of the server needs the name `localhost` for this.

### What to look out for

- Whoever gets a certificate with a name in the list is this client. So use an authority that issues certificates only for clients of the HSM.
- The server doesn't know which certificates are revoked. If a private key is stolen, remove the client from the list and restart the server. Then give the client a certificate with a new name, and add this name to the list.
- A proxy in front of the server has to pass TLS connections through. If it ends them, the server sees the certificate of the proxy, and everyone behind it is the same client.
- A browser uses the chosen certificate until it is closed. To sign in to the console with another one, close the browser first. If it still doesn't ask, it has stored the choice. Then remove this choice in the browser's settings for certificates, or for Safari in the Keychain Access app.
- Signing out of the console ends the session, but the certificate stays in the browser. Whoever can use the browser can sign in again.

## Other methods

The library `hsm-auth` has parts for other methods: OpenID Connect, accounts such as Google or GitHub, links by email, one-time passwords, passkeys, and the recovery of an account. The server doesn't use them, and has no settings or addresses for them. They are for programs of your own, which have to store the users and send the messages themselves.
