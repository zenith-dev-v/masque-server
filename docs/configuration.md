# Configuration

The server reads TOML from `--config` (default `masque.toml`). Global sections
may use defaults, but every file must explicitly define at least one
`[[listeners]]` entry and its `[listeners.auth]` table. Authentication is
deliberately fail-closed: a Basic listener cannot start until at least one
valid account is set. Unknown keys are rejected rather than silently ignored.

Start from [`deploy/config/masque.toml`](../deploy/config/masque.toml). That
file is the canonical deployable example and is tested by the release flow.

## CLI

```text
masque-server [OPTIONS]
masque-server hash-password
masque-server client-config json --endpoint <HOST:PORT> --username <NAME> [OPTIONS]
masque-server --config <PATH> check-config
masque-server --config <PATH> doctor
masque-server --config <PATH> support-bundle --out <PATH>
masque-server --config <PATH> add-listener [OPTIONS]
masque-server --config <PATH> list-users [OPTIONS]
masque-server --config <PATH> add-user --username <NAME> [OPTIONS]
masque-server --config <PATH> set-password --username <NAME> [OPTIONS]
masque-server --config <PATH> remove-user --username <NAME> [OPTIONS]
masque-server enroll-client [OPTIONS] --name <NAME> --endpoint <ADDR:PORT>

  -c, --config <PATH>       Config file [default: masque.toml]
      --cert <PATH>         Override tls.cert_path
      --key <PATH>          Override tls.key_path
      --log-format <FORMAT> Log encoding: text or json [default: text]
  -v, --verbose             Increase verbosity; repeat for trace logging
  -V, --version             Print the server version
```

`check-config` validates authentication, the TLS certificate/key pair, HTTP/2
and QUIC settings, client roster, and address pools without binding a listener
socket or creating a TUN device. It is suitable for upgrade preflight, but
cannot detect runtime conditions such as an occupied port or unavailable
kernel device.

`doctor` first performs the same configuration validation, then inspects the
current CONNECT-IP host environment. Missing Linux TUN or disabled forwarding
is an error. Interface, pool-route, firewall ACCEPT, and SNAT/MASQUERADE checks
are advisory because the service may be stopped and routing may live in
nftables, a network namespace, or an upstream gateway. The command prints what
it could not prove and exits nonzero only for hard prerequisites. It is
read-only and never configures the host.

`support-bundle` runs configuration validation and the same read-only host
inspection, then writes a new mode-`0600` JSON report. It summarizes only typed
operational fields and deliberately excludes the raw TOML, credential values,
client identities and addresses, key material, environment, logs, and traffic
details. See [Troubleshooting](troubleshooting.md#server-side-support-bundle).

`add-listener` appends a `[[listeners]]` block to the configuration file, and is
described under [Adding a listener](#adding-a-listener).

`hash-password` reads a password on stdin and prints an Argon2id hash for a
`listeners.auth.users[].password_hash`. `enroll-client` generates a client key pair for
a listener using `auth.mode = "client_cert"`; it reads `tls.cert_path` from
`--config`, so pass the same config the server uses. Both are described under
[Authentication](#authentication).

```text
enroll-client options:
      --name <NAME>         Label for this client, used in the server's logs
      --endpoint <ADDR:PORT>  What clients dial; must be reachable from them
      --ipv4 <ADDR>         Fixed tunnel IPv4, inside ip_proxy.ipv4_pool
      --ipv6 <ADDR>         Fixed tunnel IPv6, inside ip_proxy.ipv6_pool
  -o, --out <PATH>          Write the client JSON here instead of stdout
```

`RUST_LOG` overrides the default tracing filter. Logs are human-readable by
default; `--log-format json` emits newline-delimited structured JSON.

## Server

```toml
[server]
idle_timeout_secs = 60
# Optional overrides inherit idle_timeout_secs when absent.
# quic_idle_timeout_secs = 120
# http2_connection_idle_timeout_secs = 60
# tcp_tunnel_idle_timeout_secs = 1800
# udp_tunnel_idle_timeout_secs = 120
# ip_tunnel_idle_timeout_secs = 60
max_connections = 10000
max_connections_per_ip = 64
max_pending_auth_per_ip = 8
max_tunnels_per_connection = 100
```

| Key | Meaning |
| --- | --- |
| `idle_timeout_secs` | Fallback for the five idle timeouts, plus the deadline for initial Basic authentication and pending setup or response work |
| `quic_idle_timeout_secs` | QUIC connection idle timeout advertised to the peer |
| `http2_connection_idle_timeout_secs` | Idle timeout for an HTTP/2 connection with no active requests |
| `tcp_tunnel_idle_timeout_secs` | Inactivity of established TCP CONNECT tunnels over HTTP/2 and HTTP/3 |
| `udp_tunnel_idle_timeout_secs` | Inactivity of established CONNECT-UDP tunnels over both transports, with a 120-second floor |
| `ip_tunnel_idle_timeout_secs` | Inactivity of established CONNECT-IP tunnels over both transports |
| `max_connections` | Per-HTTP/3-shard or per-HTTP/2-listener connection cap; `1..1000000` |
| `max_connections_per_ip` | Process-wide live H2 + H3 connections from one source IP; `1..65536` |
| `max_pending_auth_per_ip` | Process-wide running + queued Basic/Argon2 checks from one source; `1..256` |
| `max_tunnels_per_connection` | CONNECT streams retained per connection; `1..4096` |

Supply each override as a positive number of seconds. When omitted, it
inherits `idle_timeout_secs`. Restart the server to apply changes. The
negotiated QUIC idle timeout can end the entire HTTP/3 connection before a
tunnel's inactivity timer expires. Socket addresses and shard counts belong
to [`[[listeners]]`](#listeners).

HTTP/2 bounds TLS and H2 preface handshakes independently to 10 seconds each.
After H2 establishment, a connection with no request tasks expires after
`http2_connection_idle_timeout_secs` or its fallback. The clock restarts when the last request finishes; active
tunnels retain their protocol-specific inactivity rules, including the
120-second minimum for UDP. Connection-level PING traffic does not extend the
empty-connection lifetime. Timeout shutdown sends GOAWAY and permits at most
5 additional seconds for a blocked transport flush.

On Basic listeners, the first successful authentication must occur within
`idle_timeout_secs` of accepting the QUIC connection or completing the HTTP/2
handshake, with a one-second minimum. Traffic and rejected requests do not
renew this deadline. Later
CONNECT requests still authenticate individually.

## Observability

The operational HTTP endpoint is disabled by default. Enable it for a
same-host collector with:

```toml
[observability]
listen_addr = "127.0.0.1:9090"
```

Only IPv4/IPv6 loopback addresses are accepted; wildcard and public addresses
fail validation because the endpoint intentionally has no authentication. It
serves `/healthz`, `/readyz`, `/readyz/connect-ip`, and Prometheus `/metrics`. `check-config` prints
the resolved address and paths when enabled. See
[Observability](observability.md) for metrics, alerts, and Grafana setup.

## DNS

Target hostnames in standard `CONNECT` and `CONNECT-UDP` requests are resolved
by `[dns]`. Numeric IP targets bypass DNS resolution altogether.

```toml
[dns]
mode = "async"
ip_strategy = "ipv6_first"
query_timeout_secs = 3
max_concurrent_lookups = 128
use_hosts_file = true
cache_max_entries = 4096
cache_max_ttl_secs = 300
cache_negative_ttl_secs = 30
# ca_cert_path = "/etc/masque/certs/dns-ca.crt"
upstreams = []
```

| Key | Meaning |
| --- | --- |
| `mode` | `"async"` (default, cancel-safe pure-async client) or `"system"` (legacy `getaddrinfo` blocking pool) |
| `ip_strategy` | `"ipv6_first"` (default), `"ipv4_first"`, `"ipv4_only"`, or `"ipv6_only"` |
| `query_timeout_secs` | Per-upstream query timeout in seconds (`1..=30`, default `3`) |
| `max_concurrent_lookups` | Global concurrent lookup cap (`1..=4096`, default `128`); each connection still retains an 8-lookup budget |
| `use_hosts_file` | Consult `/etc/hosts` before querying network upstreams in `async` mode (default `true`) |
| `cache_max_entries` | Bounded shared `(name, qtype)` LRU cache entries across all listeners in `async` mode (`0..=65536`, default `4096`; `0` disables caching) |
| `cache_max_ttl_secs` | Upper bound in seconds for positive cached answers (`1..=86400`, default `300`); wire `TTL=0`, high-bit TTLs (RFC 2181 §8), and DoH responses whose remaining TTL after subtracting HTTP `Age` is `0` or whose `Age` header is invalid/duplicate bypass caching (RFC 8484 §5.1) |
| `cache_negative_ttl_secs` | Upper bound in seconds for negative (`NXDOMAIN` / `NODATA`) cached answers (`0..=300`, default `30`; `0` disables negative caching; only responses with a valid RFC 2308 Authority `SOA` record whose owner matches the final negated target name or a label-boundary ancestor zone are negatively cached, bounded by `min(SOA RR TTL, SOA MINIMUM, CNAME TTLs)` after RFC 2181 §8 high-bit normalization and RFC 8484 §5.1 DoH `Age` subtraction; unrelated-zone, missing, or malformed `SOA`, NS referrals, orphan `CNAME`s, and zero/expired effective TTLs bypass negative caching) |
| `ca_cert_path` | Optional PEM CA file used alongside or instead of system roots for `tls://`, `https://`, and `quic://` upstreams (`async` mode only) |
| `upstreams` | Ordered failover list (up to `16`). When empty in `async` mode, reads `/etc/resolv.conf` nameservers, search domains, and `ndots` |

Every `dns.upstreams` entry must use an IPv4 or bracketed IPv6 literal for its
authority so the resolver never depends on DNS to bootstrap itself. Encrypted
schemes accept an optional `#<server_name>` fragment for TLS SNI and hostname
verification:

- `1.1.1.1` / `1.1.1.1:53` / `[2606:4700:4700::1111]:53` — plain UDP (automatically retries over TCP when `TC` is set)
- `udp://1.1.1.1[:53]` — plain UDP with TCP fallback
- `tcp://9.9.9.9[:53]` — DNS over TCP
- `tls://1.1.1.1[:853][#<server_name>]` — DNS over TLS (RFC 7858) with pooled TLS connections
- `https://1.1.1.1[:443][/dns-query][#<server_name>]` — DNS over HTTPS (RFC 8484) with HTTP/2 multiplexing and HTTP/1.1 fallback
- `quic://94.140.14.140[:853][#<server_name>]` — DNS over QUIC (RFC 9250)

When `mode = "system"`, `upstreams` must be empty and `ca_cert_path` must be
unset. Changes to `[dns]` take effect on restart.

## TLS

```toml
[tls]
cert_path = "/etc/masque/certs/server.crt"
key_path = "/etc/masque/certs/server.key"
```

The certificate must cover the hostname used by clients. The systemd unit runs
as group `masque`; install both files as `root:masque` with mode `0640`.

`SIGHUP` re-reads the full certificate chain and unencrypted private key from
the effective paths used at startup. New HTTP/2 and HTTP/3 handshakes use the
new identity; established connections retain the identity from their handshake
and are not interrupted. Both files are parsed and their public keys are
matched before one atomic in-memory swap, so a missing, malformed, or
mismatched replacement leaves the previous identity active.

Successful reloads also advance the TLS session namespace. A ticket issued
before the reload cannot resume across it and falls back to one full handshake,
so a renewed certificate or client-roster revocation takes effect immediately;
tickets issued after the reload remain resumable.

The file contents or symlink targets may change between reloads. Changing
`cert_path`, `key_path`, or CLI path overrides still requires a restart because
the effective startup paths themselves are deliberately fixed.

### Encrypted Client Hello

Enable ECH for TLS 1.3 on HTTP/2 and HTTP/3 by adding this optional section:

```toml
[tls.ech]
server_name = "proxy.example.com"
key_file = "/etc/masque/certs/ech.pem"
# previous_key_files = ["/etc/masque/certs/ech-previous.pem"]
```

Use an [RFC 9934](https://www.rfc-editor.org/rfc/rfc9934.html) PEM bundle
containing an unencrypted X25519 PKCS#8 private key and an `ECHCONFIG` block
with the matching RFC 9849 `ECHConfigList`. Give the ECH private key the same
file protection as the certificate private key. For example, with an OpenSSL
version that provides the `ech` command, generate a bundle with:

```sh
umask 077
openssl ech -ech_version 0xfe0d -public_name public.example.com -out ech.pem
```

The server certificate needs DNS SANs for `server_name` (the client's inner SNI)
and all configured ECH public names. The public name is the outer SNI for ECH.
Run `masque-server --config /etc/masque/masque.toml check-config` to verify the
keys and names before starting the service. Certificate renewals via `SIGHUP`
also validate the names in use.

Both peers must support ECH. Give the client the base64 data inside the
`ECHCONFIG` block as its proxy ECH configuration, or publish it as the `ech`
parameter in a DNS HTTPS or SVCB record for clients that discover it via
[RFC 9848](https://www.rfc-editor.org/rfc/rfc9848.html). Keep the client
configured to verify the inner name. Clients with no ECH configuration can
still connect with ordinary TLS. ECH applies to the client-to-proxy handshake,
including connections used for CONNECT, CONNECT-UDP, and CONNECT-IP.

ECH key settings and file contents take effect after a restart. To rotate,
make the new bundle active and list the previous bundle in
`previous_key_files`. Restart all servers that handle the published name
before distributing the new public configuration. Previous keys still decrypt
ClientHellos, while retry responses advertise only configs from the active
bundle. Remove previous keys after clients and DNS caches have picked up the
new configuration. A client using TLS client-certificate authentication should
receive the new config before the previous key is removed, since an
[ECH-rejected handshake](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.7)
does not send client credentials and the listener still requires them.

## Authentication

Each `[listeners.auth]` selects how clients prove who they are on that socket.
The two modes are mutually exclusive *on one socket* — `client_cert` makes the
TLS handshake demand a certificate, so a credential-based client cannot even
connect, and vice versa. To serve both kinds of client, define two listeners.

| Key | Meaning |
| --- | --- |
| `enabled` | Master switch. `false` disables authentication whatever `mode` says |
| `mode` | `basic` (default) or `client_cert` |
| `stealth` | Legacy field, accepted but ignored; failed Basic authentication always returns an empty `404` |
| `[[listeners.auth.users]]` | `basic` only; one or more accounts on this socket |
| `users[].username` | Unique Basic username on this listener |
| `users[].password_hash` | Argon2id PHC string |
| `users[].account_id` | Optional ASCII identifier (`1..=128` printable non-whitespace bytes) sharing `max_tunnels` concurrency accounting across listeners; all entries sharing an `account_id` must declare identical `max_tunnels` (without `account_id`, Basic quotas stay isolated per listener) |
| `users[].enabled` | Allow this Basic account to authenticate (`true` by default; `false` rejects before Argon2) |
| `users[].allow_tcp`, `allow_udp`, `allow_ip` | Optional per-account protocol overrides (`false` denies with `403`; `true` never re-enables a globally disabled proxy) |
| `users[].max_tunnels` | Optional concurrent tunnel cap (`1..=1000000`, returns `503` when full): shared across HTTP/2 and HTTP/3 listeners that specify the same `account_id` (every entry sharing that ID, including disabled ones, must agree on `max_tunnels`), or per-listener when `account_id` is omitted |
| `users[].tcp_targets`, `users[].udp_targets`, `users[].ip_targets` | Optional per-account CIDRs (`allow_targets`, `deny_targets`) and `allow_ports` (`tcp_targets`/`udp_targets` only) monotonically narrowing global and listener policies; `ip_targets` enforces bidirectional CONNECT-IP egress and ingress filtering (preserving quoted RFC 9484 §6 router ICMP errors) and narrows advertised routes on both scoped and unscoped tunnels |
| `[[clients]]` | `client_cert` only; the roster of allowed clients |

Choose `basic` for peers that send HTTP Basic credentials, or `client_cert`
for peers that authenticate using a registered TLS client public key. See
[CONNECT-IP compatibility](protocols.md#legacy-connect-ip-format).

### `mode = "basic"` (default)

Credentials are checked on every CONNECT request, so one authorized tunnel does
not authorize later streams that omit the header.

```toml
[[listeners]]
listen_addr = "0.0.0.0:443"
transport = "http3"
shards = 1

[listeners.auth]
enabled = true
mode = "basic"
# Send Basic credentials on the first CONNECT request.

[[listeners.auth.users]]
username = "proxy-user"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$..."

[[listeners.auth.users]]
username = "phone"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$..."
```

Generate the hash without placing the password in process arguments, which
would expose it to every user on the host through the process list:

```sh
printf '%s' 'a-strong-password' | masque-server hash-password
```

Clients send `Proxy-Authorization: Basic BASE64(user:password)` on each
request, including the first CONNECT. Standard CONNECT-IP over HTTP/2 or
HTTP/3 also accepts `Authorization: Basic BASE64(user:password)` as described
in [RFC 9484 §11](https://www.rfc-editor.org/rfc/rfc9484.html#section-11).
Send exactly one credential field. For standard CONNECT-IP, a request
containing both header names is ambiguous and is rejected.

Missing, malformed, duplicated, unknown, or wrong credentials receive the
same empty `404` as an unsupported request, without `Proxy-Authenticate`.
Authentication capacity failures also use this response. Metrics retain the
internal failure reason.

This applies to both new and existing configurations. The legacy `stealth`
field remains accepted, but neither `false` nor omission restores a 407
challenge. Peers that only send credentials after a challenge must be configured
to send them proactively. Account changes remain reloadable with `SIGHUP`.

This removes the proxy authentication challenge from unauthenticated responses.
QUIC/TLS handshakes and traffic patterns remain observable. Authentication timing
is not deliberately equalized because doing so would turn malformed probes into
Argon2 work.

The server accepts at most 4,096 accounts on one listener and refuses to start
if there are no users, usernames are duplicated, a username is empty or
contains `:`, or a hash is not valid Argon2id. Existing single-user `username` /
`password_hash` fields remain accepted for upgrade compatibility, but cannot be
mixed with `[[listeners.auth.users]]`.

#### Basic account management

Accounts on one Basic listener share the socket's address, port, transport, and
TLS identity, while each `[[listeners.auth.users]]` entry may set `enabled`,
`account_id`, `allow_tcp`/`allow_udp`/`allow_ip`, `max_tunnels`, and
`tcp_targets` / `udp_targets` / `ip_targets` to monotonically narrow global and
listener rules. When two listeners share the same user and should enforce one
combined `max_tunnels` ceiling across transports, set identical `account_id`
values on those entries and keep their `max_tunnels` setting consistent (either
all omitted or the same limit; mismatched limits across entries sharing an
`account_id` are rejected on startup, `check-config`, and `SIGHUP`); otherwise
same-named accounts on different listeners keep independent quotas. Even when
`enabled = false`, all account fields remain
validated on startup, `check-config`, and `SIGHUP` reload. The management commands preserve comments,
validate the complete result, hold the same advisory edit lock as
`add-listener`, and replace the file atomically:

```sh
printf '%s\n' 'phone-password' | sudo masque-server \
  --config /etc/masque/masque.toml add-user \
  --username phone --password-stdin

sudo masque-server --config /etc/masque/masque.toml list-users

printf '%s\n' 'replacement-password' | sudo masque-server \
  --config /etc/masque/masque.toml set-password \
  --username phone --password-stdin

sudo masque-server --config /etc/masque/masque.toml remove-user \
  --username phone
sudo systemctl reload masque
```

When more than one Basic listener exists, select one with
`--listen-addr <ADDR:PORT>`. Add `--transport http2|http3` only when TCP and UDP
listeners share the same numeric address. `add-user` and `set-password` accept
an existing `--password-hash`; `--password-stdin` hashes plaintext without
putting it in process arguments. With neither option, an interactive terminal
prompts securely and unattended use generates a strong password and prints it
once before committing its hash.

The first account edit migrates the legacy scalar pair to repeated user tables.
Duplicate additions and unknown users are rejected without changing the file;
the final account cannot be removed. Send `SIGHUP` after a successful edit.
Unchanged Basic accounts keep their existing tunnels across `SIGHUP` reloads
and preserve their `max_tunnels` live accounting, whereas removed, disabled,
password-rotated, or policy-modified accounts have their active tunnels closed on
both HTTP/2 and HTTP/3.

When adding an account, the command can export the endpoint, transport,
username, and password as JSON before discarding the plaintext password.

```sh
printf '%s' 'phone-password' | sudo masque-server \
  --config /etc/masque/masque.toml add-user \
  --username phone --password-stdin \
  --emit-client json --client-endpoint proxy.example.com:8449 \
  --client-name phone --client-out /root/phone-basic.json
```

Specify the public endpoint explicitly with `--client-endpoint`. The JSON
records the selected HTTP transport. `--client-out` creates a new mode-`0600`
file and refuses an existing path. Without it, the JSON goes to stdout with a
warning because it contains the plaintext password.

The server retains only Argon2id hashes, so it cannot export an old account's
password. If the plaintext is known, generate a client file without editing the
account:

```sh
printf '%s' 'phone-password' | masque-server client-config json \
  --endpoint proxy.example.com:8449 --username phone --transport http3 \
  --out /root/phone-basic.json
```

#### UDP relays and TLS identity

An HTTP/3 client may dial a UDP relay while TLS terminates at this server.
The address used to reach the relay and the name verified in the server
certificate may differ. Configure the peer's TLS server name and certificate
verification according to its documentation, and retain certificate validation.
The relay must forward UDP to the HTTP/3 listener.

For diagnostics, `masque-probe` accepts `--resolve` to dial a selected address
while keeping the endpoint hostname for TLS verification. See
[Troubleshooting](troubleshooting.md#fake-ip-dns-and-route-selection).

### `mode = "client_cert"`

Clients authenticate once, with a TLS client certificate, during the TLS
handshake. Nothing is checked per request: every stream on an established
connection is already authorized. Standard CONNECT and CONNECT-UDP keep working
alongside CONNECT-IP if their sections are enabled — the mode changes who may
connect, not what they may ask for.

```toml
[[listeners]]
listen_addr = "0.0.0.0:443"
transport = "http3"
shards = 1

[listeners.auth]
enabled = true
mode = "client_cert"

[[clients]]
name = "laptop"
public_key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE..."
ipv4 = "10.89.0.2"
ipv6 = "fd00:abcd::2"

[[clients]]
name = "phone"
public_key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE..."
ipv4 = "10.89.0.3"
ipv6 = "fd00:abcd::3"
```

| `[[clients]]` key | Meaning |
| --- | --- |
| `name` | Label used in the server's logs. Optional but makes them readable |
| `public_key` | The client's ECDSA P-256 public key: base64 SubjectPublicKeyInfo DER, or a `-----BEGIN PUBLIC KEY-----` block |
| `ipv4` | Fixed CONNECT-IP address, inside `ip_proxy.ipv4_pool` |
| `ipv6` | Fixed CONNECT-IP address, inside `ip_proxy.ipv6_pool` |
| `enabled` | Allow this client to handshake (`true` by default; `false` rejects at TLS while preserving pinned IP reservations) |
| `allow_tcp`, `allow_udp`, `allow_ip` | Optional per-client protocol overrides (never widens global switches; disallowed requests return `403`) |
| `max_tunnels` | Optional process-wide concurrent tunnel cap for this client's key across all `client_cert` listeners (`1..=1000000`, `503` when full) |
| `tcp_targets`, `udp_targets`, `ip_targets` | Optional CIDRs (`allow_targets`, `deny_targets`) and `allow_ports` (`tcp_targets`/`udp_targets` only) monotonically narrowing global and listener policies; `ip_targets` enforces bidirectional CONNECT-IP egress/ingress filtering (preserving quoted RFC 9484 §6 router ICMP errors) and narrows advertised routes on both scoped and unscoped tunnels |

#### Enrolling a client

There is no enrollment API to call. The operator generates the key pair and
distributes it:

```sh
masque-server --config masque.toml enroll-client \
    --name laptop --endpoint 203.0.113.9:443 \
    --ipv4 10.89.0.2 --ipv6 fd00:abcd::2 --out client.json
```

This prints the `[[clients]]` roster entry and exports the endpoint with its
port, the SEC1 private key in base64, the pinned server public key in PEM, and
any fixed tunnel addresses in JSON. Treat the JSON as a secret.
`--out` creates a new mode-`0600` file on Unix and refuses an existing path.
Without it, the JSON goes to the terminal.

Nothing is written to the server configuration automatically. Append the
`[[clients]]` block yourself, then run `systemctl reload masque` or restart.

## Listeners

`[[listeners]]` is the required, complete list of sockets. Each entry owns its
address, shard count, and authentication mode. There is no top-level `[auth]`
and `[server]` does not contain listener settings.

```toml
[[listeners]]
listen_addr = "0.0.0.0:443"
shards = 1

[listeners.auth]
enabled = true
mode = "basic"

[[listeners.auth.users]]
username = "proxy-user"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$..."

[[listeners]]
listen_addr = "0.0.0.0:4443"
transport = "http2"
shards = 1

[listeners.auth]
enabled = true
mode = "client_cert"
```

| `[[listeners]]` key | Meaning |
| --- | --- |
| `listen_addr` | Required; there is no default, so a typo cannot silently land on someone else's port |
| `transport` | `http3` (default) binds UDP/QUIC; `http2` binds TCP/TLS |
| `shards` | HTTP/3 event loops; defaults to `1`. HTTP/2 must use exactly `1` |
| `max_datagram_size` | Optional HTTP/3 packet ceiling; inherits `quic.max_datagram_size` when absent and is rejected on HTTP/2 |
| `[listeners.auth]` | Required; authentication is always explicit per socket |
| `[listeners.tcp_targets]` / `[listeners.udp_targets]` | Optional restrictions on CONNECT and CONNECT-UDP destinations for this listener |

TLS, HTTP/2 and QUIC defaults, global TCP/UDP target policies, connection
limits, one `[[clients]]` roster, one TUN device, one CONNECT-IP address pool,
and one routing table stay server-wide. That is the reason to run two listeners in one process
rather than two processes — two processes would need two TUN devices and two
address pools, and overlapping pools hand the same tunnel address to two
clients.

Add either target table to a listener to narrow the corresponding global
policy. For example, the following TCP restriction permits port 443 in a
documentation network if the global TCP policy also permits the destination:

```toml
[listeners.tcp_targets]
allow_targets = ["192.0.2.0/24"]
deny_targets = ["192.0.2.10/32"]
allow_ports = [443]
```

Omit `allow_targets` or `allow_ports` to inherit that dimension from the global
policy. An explicit empty list denies every target in that dimension.
`deny_targets` adds to the global denies. Every resolved address must pass both
policies. Invalid CIDRs and port zero are rejected by `check-config`.

Global `tcp_proxy` and `udp_proxy` allow/deny lists also require valid IPv4 or
IPv6 CIDRs. Startup and `check-config` reject any malformed entry, including
entries in a disabled proxy, and report the section, field, and zero-based
entry index. An invalid deny rule is never silently skipped. Empty allow lists
still deny all targets; empty deny lists add no exclusions.
CONNECT-IP has its own `ip_proxy.allow_targets` / `deny_targets` policy.
TCP/UDP listener restrictions do not apply to it. Restart after editing any
destination policy.

Use one HTTP/3 shard until a benchmark shows one event loop is CPU-bound.
Memory and the effective connection capacity increase with the shard count.
HTTP/2 uses Tokio tasks for its TCP connections and therefore requires
`shards = 1`.

The server refuses to start when two listeners using the same transport contend
for the same address. This is not left to the kernel to report: an HTTP/3
listener with more than one shard opens its UDP socket with `SO_REUSEPORT`, so a
second HTTP/3 listener on that address would join the load-balancing group and
be handed connections meant for the other authentication mode. One HTTP/2 and
one HTTP/3 listener may intentionally use the same numeric IP and port because
they bind independent TCP and UDP sockets.

Wildcards count as contention. `0.0.0.0` claims every IPv4 address on its port,
so it conflicts with `127.0.0.1` on that port. `::` is treated as claiming IPv4
as well, because whether it really does is the kernel's `IPV6_V6ONLY` default —
`0` on Linux unless `net.ipv6.bindv6only` says otherwise. Nothing here sets that
option, so `[::]:443` beside `0.0.0.0:443` is refused everywhere rather than
binding on some hosts and failing on others.

Addresses are compared in canonical form, so `[::ffff:127.0.0.1]:443` and
`127.0.0.1:443` are recognised as the same interface rather than passing the
check and then failing to bind — or, under `SO_REUSEPORT`, binding successfully
and leaving one listener shadowing the other's traffic. The error names which of
the three it found: the same address twice, one address written two ways, or a
wildcard covering another.

Port `0` is exempt. It asks the kernel for whichever port is free, so several
listeners may use it. Every shard of one listener shares the same selected port,
and the live `listening` log lines report that address. `check-config` is
side-effect-free and therefore reports the configured `:0`; no port has been
selected until the server binds.

For HTTP/3, `shards = 0` (one per core) is rejected when more than one listener
is configured; give each listener an explicit count. The 32-shard cap applies
to the total HTTP/3 shard count, not to HTTP/2 connection tasks. The budget for
concurrent password verification is sized from Basic listener workers alone,
so adding a certificate listener does not widen what unauthenticated callers
can demand.

Run `masque-server --config masque.toml check-config` to validate a listener
file before restarting. It prints the resolved listeners, with the shard counts
the server will actually run rather than the ones written down
— `shards = 0` expanded to one per core, and any excess capped:

```
configuration is compatible with masque-server 0.8.0: /etc/masque/masque.toml
listener 0.0.0.0:443 transport=http3 auth=basic shards=1 max_datagram_size=1350
listener 0.0.0.0:4443 transport=http2 auth=client_cert shards=1
```

#### How the certificate is checked

The TLS handshake verifies possession of the client key. The server checks
the public key against the roster and accepts a self-signed client certificate
without using its subject or CA chain as identity.

A key that is not on the roster is refused during the handshake with a TLS
`access_denied` alert, before it can open a stream. The rejected key is logged
in exactly the form you can paste into a `[[clients]]` entry, so enrolling a new
client needs no separate key extraction step.

The enrollment JSON includes the **server** certificate's public key for
pinning. `scripts/gen-certs.sh` can generate a P-256 server certificate. When
rotating the server key, distribute an updated pin to each peer that uses it.

#### Pinned addresses

`ipv4` / `ipv6` bypass the dynamic pool and give that client the same address
every time. This is required for clients that configure their tunnel interface
from their own configuration rather than from the `ADDRESS_ASSIGN` capsule: if
the two sides disagree, traffic is dropped in both directions — inbound as a
spoofed source, outbound by the client's own filtering. Omit them only for
clients that do read `ADDRESS_ASSIGN`.

Pinned addresses are withheld from dynamic allocation for the process lifetime,
so an offline client keeps its address. When a replacement connection arrives
before its stale predecessor times out, the same authenticated identity may
reclaim the addresses immediately and the newest tunnel owns their return
route — a network change does not cost a minute of downtime.

Dynamic allocation begins at network address `+2`; `+1` belongs to the server's
own TUN interface.

#### Revoking a client

Edit the roster and/or replace both TLS files, then send `SIGHUP`:

```sh
systemctl reload masque            # or: kill -HUP $(pidof masque-server)
```

The server always reloads the certificate chain, private key, and every active
Basic account set, disconnecting live HTTP/2 and HTTP/3 tunnels whose Basic
user was removed, disabled, had its password hash rotated, or had its account
policy changed, while keeping unrelated accounts untouched. When any listener
uses `auth.mode = "client_cert"`, it also re-reads `[[clients]]` from the same
configuration file, disconnects a live connection whose entry was removed,
disabled, or changed, and leaves every other tunnel untouched. A removed or
disabled client's next attempt is refused at the handshake. Adding or re-enabling
an entry works the same way, so a client can be re-enrolled without a restart.

TLS identity and active Basic/certificate credentials form one validated reload
transaction. A malformed certificate, mismatched private key, duplicate Basic
username, invalid password hash, unparseable client key, or invalid pinned
address rejects the whole update and leaves the running snapshots in force.
Listen addresses, transports, authentication modes, pools, and tuning remain
fixed until restart.

Editing an existing entry counts as revocation: the client is disconnected and
must reconnect to pick up its new pinned addresses, which are chosen when the
tunnel is set up.

Reload is unavailable when the server was started without a config file, since
there is nothing to re-read.

#### Startup validation

The server refuses to start when:

- `mode = "client_cert"` and no `[[clients]]` entry exists — an empty roster
  admits nobody, which looks exactly like a broken TLS setup;
- a `public_key` is unparseable or is not ECDSA P-256;
- two entries share a `public_key`, or pin the same address;
- a pinned address falls outside its pool, or is the pool's gateway address —
  checked only while `ip_proxy.enabled = true`, since there is no pool to
  validate against otherwise.

`[[clients]]` entries outside this mode are ignored, do not reserve addresses,
and produce a startup warning.

### Disabling authentication

`listeners.auth.enabled = false` turns off authentication on that listener and
logs a warning. This is only
appropriate in an isolated test environment or behind another trusted
authentication boundary.

### Adding a listener

`add-listener` appends one `[[listeners]]` block to an existing configuration
file. Run without flags it prompts for everything, defaulting to a free port and
to whichever authentication mode the file does not serve yet:

```sh
masque-server --config /etc/masque/masque.toml add-listener
```

```
Transport (http3 | http2) [http2]:
Listen address (ip:port) [0.0.0.0:4443]:
Authentication mode (basic | client_cert) [client_cert]:
```

The shard prompt appears only for HTTP/3; HTTP/2 always uses one listener
worker and schedules connections as Tokio tasks.

A Basic listener also asks for a username and a password. The password is read
without echo and confirmed; leaving it empty generates a strong one and prints
it once. Only the Argon2id hash is written to the file.

Every value can be given as a flag instead, which is also what a provisioning
script must do — prompting requires a terminal, and without one a missing value
is an error rather than a hang:

```sh
printf '%s' 'replace-this-password' | \
  masque-server --config /etc/masque/masque.toml add-listener \
    --transport http2 --listen-addr 0.0.0.0:443 \
    --mode basic --password-stdin --username proxy-user --yes
```

```text
add-listener options:
      --listen-addr <ADDR:PORT>  Address for the new socket
      --transport <TRANSPORT>  http3 | http2 [scripted default: http3]
      --mode <MODE>         basic | client-cert
      --shards <N>          Event loops for this listener [default: 1]
      --max-datagram-size <BYTES>  Override the HTTP/3 QUIC packet ceiling
      --username <NAME>     Basic username
      --password-hash <PHC>  Argon2id hash, as printed by hash-password
      --password-stdin      Read the password from stdin and hash it here
      --emit-client json   Export Basic connection details as JSON
      --client-endpoint <HOST:PORT>  Public endpoint written to that client config
      --client-name <NAME>  Optional label
      --client-out <PATH>   Create a private client file instead of using stdout
      --disable-auth        Write enabled = false (trusted networks only)
      --no-bind-check       Do not test-bind the new address
      --dry-run             Print the block; leave the file unchanged
  -y, --yes                 Skip the confirmation prompt
```

Combinations that would be ignored are refused rather than dropped:
`--username`, `--password-hash`, and `--password-stdin` apply to `--mode basic`
only, and `--disable-auth` cannot be combined with `--mode`, since a listener
that demands nothing has no mode to record. `--max-datagram-size` applies only
to HTTP/3; HTTP/2 uses `[http2].max_datagram_size`.

The four client-output options have the same safety and file format described
under [Basic account management](#basic-account-management). They apply only to
an authenticated HTTP/3 Basic listener; `--password-hash` cannot produce a
client file because the plaintext is intentionally unrecoverable, and
`--dry-run` cannot promise a two-file result.

A Basic `--dry-run` must be given a password through `--password-stdin` or an
existing hash through `--password-hash`. It never generates a password whose
only recoverable copy would be omitted from the dry-run output.

#### What is checked, and what is not

Before writing, the merged file is parsed and put through the same validation
`check-config` runs — address overlap with an existing listener, credentials,
shard counts, the client roster behind a certificate listener — and the new
address is then bound once to see that nothing else holds it. If any of it
fails, the error says so and the file is left byte for byte as it was.

The bind test exists because `check-config` is side-effect-free and therefore
says nothing about an occupied port, while the server binds every listener at
startup and exits if one fails: a bad address would take down the listeners that
work today at the next restart. It is a probe of the moment it runs, not a
reservation, so **restart the server and confirm it came up**; nothing here can
promise a start that happens minutes later. Use `--no-bind-check` when the
address becomes available only later — a floating address, or a service running
in another network namespace.

The file is replaced atomically, keeping its mode and owner, so a password hash
is never exposed and the service does not lose read access. Comments survive:
the block is appended as text rather than the file being regenerated.

Concurrent `add-listener` edits are refused. One run holds an advisory lock
(`.masque.toml.lock` beside the configuration) so a second one stops
immediately. A final content comparison immediately before replacement also
catches normal editor and script changes that do not honour the lock. No
portable file API can exclude an uncooperative writer racing the final rename,
so configuration-management tools should take the same lock or avoid writing
the file while this command runs.

Two ordering rules follow from the validation being real:

- A `client_cert` listener needs at least one `[[clients]]` entry, because the
  server refuses to start without one. Run
  [`enroll-client`](#enrolling-a-client) and append its `[[clients]]` block
  first.
- A file whose only listener uses `shards = 0` (one per core) has to be given an
  explicit count first; that setting has no meaning once a second listener
  exists.

A new socket is bound at startup, so restart the server afterwards, and open
UDP for an HTTP/3 listener or TCP for an HTTP/2 listener. `SIGHUP` reloads TLS
identity and active Basic/certificate credentials — it never adds, removes, or
rebinds a listener.

## HTTP/2

```toml
[http2]
initial_stream_window = 1048576
initial_connection_window = 16777216
max_concurrent_streams = 128
max_header_list_size = 8192
max_send_buffer_size = 262144
data_frame_budget = 262144
max_datagram_size = 65527
```

These values apply only to listeners with `transport = "http2"`:

| Key | Meaning |
| --- | --- |
| `initial_stream_window` | Initial request-stream receive credit; `1..16777216` |
| `initial_connection_window` | Initial aggregate receive credit per connection; `1..67108864` |
| `max_concurrent_streams` | Concurrent request streams advertised per connection; `1..4096` |
| `max_header_list_size` | Maximum decoded request header list size; `1..1048576` |
| `max_send_buffer_size` | Maximum response bytes buffered per stream by the H2 implementation; `1..16777216` |
| `data_frame_budget` | Connection-level allowance for queued small DATA-frame overhead; `1..16777216`. Packetized CONNECT-IP needs more than h2's generic HTTP default, but raising it increases the memory an abusive connection can consume. |
| `max_datagram_size` | Maximum UDP payload or IP packet carried in one DATAGRAM capsule; `1..65527` |

HTTP/2 CONNECT-UDP and CONNECT-IP DATAGRAM capsules are reliable and ordered
because they travel over TCP. Prefer HTTP/3 for normal operation and use
HTTP/2 where UDP/QUIC is blocked.

## QUIC and UDP

```toml
[quic]
max_datagram_size = 1350
initial_max_streams_bidi = 128
enable_dgram = true
enable_udp_gso = false
enable_udp_gro = true
enable_io_uring = true
udp_recv_buffer_size = 8388608
udp_send_buffer_size = 8388608
cc_algorithm = "bbr2"
# max_pacing_rate_mbps = 1000
initial_congestion_window_packets = 32
initial_max_data = 16777216
initial_max_stream_data = 4194304
max_connection_window = 25165824
max_stream_window = 16777216
dgram_recv_queue_len = 2048
dgram_send_queue_len = 2048
discover_pmtu = false
pmtud_max_probes = 3
retry_mode = "adaptive"
retry_connection_threshold = 64
retry_token_ttl_secs = 30
```

Important relationships:

- `initial_max_data` must not exceed `max_connection_window`.
- `initial_max_stream_data` must not exceed `max_stream_window`.
- `initial_max_streams_bidi` is limited to 4096.
- `max_connection_window` is limited to 1 GiB and `max_stream_window` to
  256 MiB.
- Both `dgram_*_queue_len` values must be `1..4096`; queue depth is measured in
  whole datagrams, so increasing it raises per-connection memory directly.
- Path-MTU discovery cannot probe beyond `max_datagram_size`; raising only
  `discover_pmtu` has no benefit. `pmtud_max_probes` (`1..=10`, default `3`)
  controls consecutive probe failures per candidate size per RFC 8899 §5.1.2,
  and an accepted `PeerMigrated` path change revalidates the active path's
  PMTU when `discover_pmtu = true` (resetting cached PMTU state on paths with
  active PMTUD state, while newly created server migrated paths without native
  PMTUD state perform an independent bounded `>= 1280`-byte QUIC `DATAGRAM`
  verification using reserved Context ID `0x21` before admitting or retaining
  IPv6 CONNECT-IP tunnels, and cap both migrated-path forwarding and outer QUIC
  UDP serialization — including multi-`DATAGRAM` coalescing and `BufferTooShort`
  fallbacks — at that verified 1280-byte inner size and verified outer wire size
  rather than trusting the unprobed path send ceiling).
- `quic.max_datagram_size` remains the default for every HTTP/3 listener. An
  individual listener may override it in its own block:

  ```toml
  [[listeners]]
  listen_addr = "[::]:9449"
  transport = "http3"
  max_datagram_size = 1200
  ```

  The override must be `1200..65535`, is rejected on HTTP/2, and needs a
  restart. Keep ordinary direct listeners at the 1350 default; 1200 is useful
  for a low-MTU path or an inner QUIC connection carried through another
  MASQUE hop. A 1200-byte listener cannot carry the default 1280-byte
  CONNECT-IP packets: when native QUIC `DATAGRAM`s are negotiated, any IPv6
  CONNECT-IP tunnel whose confirmed or expired effective MTU falls below 1280
  bytes is aborted per RFC 9484 §7.2 (when `discover_pmtu = true` and the
  negotiated ceiling allows >= 1280 bytes, setup/revalidation waits up to 5
  seconds without holding leases while initial/migration probes finish), while
  IPv4-only scoped CONNECT-IP tunnels and HTTP/3 capsule fallback tunnels
  remain usable (reserve 1200-byte native listeners for CONNECT-UDP/TCP or
  IPv4-only CONNECT-IP, or keep the listener at >= 1350).
- UDP GSO is opt-in because some virtual egress paths advertise it but drop
  super-packets. Enable it only after an external-path A/B test.
- `enable_io_uring` enables the dedicated Linux per-shard `io_uring` loop
  (multishot `recvmsg` with a provided buffer ring and batched completion-driven
  sends), including when CONNECT-IP attaches a shared TUN device. If the kernel
  rejects the ring or probes fail at startup, the shard logs a warning and
  falls back automatically to the Tokio `recvmmsg`/`sendmmsg` loop. Set
  `enable_io_uring = false` to force the Tokio path.
- `udp_recv_buffer_size` and `udp_send_buffer_size` request `SO_RCVBUF` and
  `SO_SNDBUF` once per QUIC shard socket, in bytes. On Linux, each
  configuration limit is the greater of 16 MiB and the corresponding
  `net.core.rmem_max` or `net.core.wmem_max`, bounded by the kernel's
  signed socket buffer accounting range. Validation uses 16 MiB if the
  parameter is unavailable or the platform is not Linux. Each omitted field
  requests 8 MiB, including on upgrade. Existing explicit values are preserved.
  Set a field to zero to keep that direction's OS default. Changes apply to
  the server's QUIC shard sockets on restart. If the OS caps or rejects a
  request, startup logs warn and the server uses the available buffer.
  Startup `udp_recv_buffer_bytes` / `udp_send_buffer_bytes` and the per-shard
  `masque_quic_udp_socket_buffer_bytes` gauge report the actual kernel values,
  not the request. Linux reports twice the accepted request for bookkeeping;
  a successful 8 MiB request normally reads back as 16 MiB. Gauge samples are
  omitted if readback fails. Limits apply per socket, so budget across all
  HTTP/3 listeners and shards. Increasing buffers cannot repair an egress
  path that drops GSO aggregates; compare GSO on/off with identical buffers.
  For rollback, confirm the target release accepts these fields and their
  configured values. Earlier releases with socket-buffer tuning cap requests
  at 16 MiB.
- Supported congestion controllers are `cubic`, `reno`, and `bbr2`. BBR2 is
  the default. Paced output uses bounded packet groups; compare throughput,
  latency, and loss on the deployment's actual path. An explicit controller is
  preserved on upgrade. Older configurations that omit `cc_algorithm` adopt
  the new default when upgraded; set `cc_algorithm = "cubic"` before upgrading
  if the existing behavior must be retained.
- `max_pacing_rate_mbps` (optional, `1..=1000000`) caps the per-connection
  BBR2 QUIC pacer rate in megabits per second. Requires `cc_algorithm` to be
  `bbr`, `bbr2`, or `bbr2_gcongestion`.
- `initial_congestion_window_packets` must be at least `1`.
- `retry_mode = "adaptive"` accepts tokenless Initial packets below
  `retry_connection_threshold`, avoiding an extra low-load round trip. At or
  above the per-shard threshold, the server sends a stateless, authenticated
  Retry token before allocating connection state. `always` validates every
  source address; `off` is appropriate only for trusted networks or controlled
  comparisons. Tokens expire after `retry_token_ttl_secs` (`1..300`), are
  listener-bound, and tolerate source-port changes behind NAT.
  A threshold above `server.max_connections` is valid: the smaller connection
  cap then bounds state before adaptive Retry would activate.

Queue depths trade memory and latency for burst tolerance. QUIC DATAGRAM frames
are not retransmitted; a full queue drops traffic.

### Client-driven two-hop MASQUE

A peer that supports nested proxy connections can establish an Exit MASQUE
connection through an Entry MASQUE connection. This is a nested client connection, not a server-to-server
option: the Entry needs only an ordinary HTTP/3 listener, while the client dials
another HTTP/3 listener on the Exit through a CONNECT-UDP tunnel.

The two QUIC layers must not use the same 1350-byte packet ceiling. A complete
inner 1350-byte QUIC packet, plus the outer HTTP Datagram and QUIC framing,
does not fit in a 1350-byte outer packet. TCP may appear to work while UDP
tests time out or larger transfers stall. Use these values:

| Role | Listener use | `max_datagram_size` |
| --- | --- | --- |
| Entry | Outer MASQUE connection from the client | `1350` (the default) |
| Exit | Direct client connections | `1350` (the default) |
| Exit | Inner MASQUE connection carried through Entry | `1200` |

Prefer a dedicated Exit port for the nested path. The relevant part of the
Exit configuration is:

```toml
# Direct clients retain the normal packet ceiling.
[[listeners]]
listen_addr = "[::]:8449"
transport = "http3"
shards = 1

[listeners.auth]
enabled = true
mode = "basic"

[[listeners.auth.users]]
username = "exit-direct"
password_hash = "$argon2id$..."

# The client reaches this listener through its Entry proxy.
[[listeners]]
listen_addr = "[::]:8450"
transport = "http3"
shards = 1
max_datagram_size = 1200

[listeners.auth]
enabled = true
mode = "basic"

[[listeners.auth.users]]
username = "exit-relay"
password_hash = "$argon2id$..."

[quic]
max_datagram_size = 1350
```

Replace the abbreviated hashes with values produced by `hash-password`, allow
UDP port 8450 from the Entry's egress address on the Exit host, and point the
client's Exit policy at that port. Account for both address families if the
Exit hostname has A and AAAA records. The Entry configuration does not need a
`1200` override. If an Exit is used only through an Entry, its sole listener
may use `1200` instead of adding a second port.

`max_datagram_size` is a QUIC UDP-packet ceiling, not an operating-system
interface MTU. The listener setting constrains both directions of the inner
QUIC connection through transport negotiation; no separate client-side MASQUE MTU option is needed for this listener setting. Do not expect `discover_pmtu` to remove the encapsulation overhead.

The 1200-byte listener is suitable for CONNECT and CONNECT-UDP. It cannot carry
the default 1280-byte CONNECT-IP packets. Keep CONNECT-IP on a normal listener,
or lower `ip_proxy.tun_mtu` consistently on the server and client and validate
full-size packets before using CONNECT-IP through two hops.

## TCP policy

```toml
[tcp_proxy]
enabled = true
include_proxy_status = false
connect_timeout_secs = 10
allow_targets = ["0.0.0.0/0", "::/0"]
deny_targets = [
  "127.0.0.0/8",
  "10.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
]
```

Resolved addresses must match an allow prefix and must not match a deny prefix.
Deny rules take precedence. Keep loopback, link-local, private, metadata, and
management networks denied unless access is intentional.

TCP and UDP targets always reject unspecified addresses (`0.0.0.0`, `::`,
and IPv4-mapped zero), even if a CIDR allow rule includes them. Some kernels
route these destinations to local services. This check applies to literals
and every DNS answer; one unspecified answer rejects the whole request.
To intentionally reach a local service, use its concrete loopback address and
explicitly allow it instead.

`connect_timeout_secs` (`1..300`) covers both DNS resolution and the staggered
IPv6/IPv4 connection attempts. The server starts the other address family after
250 ms, or immediately when the preceding attempt fails.

When enabled, TCP's `include_proxy_status` returns a standard RFC 9209
error category to an authenticated CONNECT client if target setup fails.
It defaults to `false` and applies independently of the CONNECT-UDP
setting. The header carries no target address or system error text.

## UDP policy

```toml
[udp_proxy]
enabled = true
enable_bind = false
bind_max_contexts = 64
# bind_public_addresses = ["203.0.113.10", "2001:db8::10"]
# bind_local_addresses = ["10.0.0.5"]
connect_timeout_secs = 10
include_proxy_status = false
uri_template = "/.well-known/masque/udp/{target_host}/{target_port}/"
enable_udp_gso = false
allow_targets = ["0.0.0.0/0", "::/0"]
deny_targets = [
  "127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
  "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
]
```

Omitting `[udp_proxy]` or `deny_targets` uses the same private, link-local and
loopback denies as TCP. Explicit lists, including `deny_targets = []`, retain
their meaning. The UDP allow default remains IPv4-only; the dual-stack example
above explicitly enables IPv6.

Set `include_proxy_status = true` to send a standard RFC 9209 error
category on authenticated CONNECT-UDP target setup failures over HTTP/2
and HTTP/3. The field is off by default. HTTP status codes stay the same
and the field contains no target address or system error text.

The template must retain `{target_host}` and `{target_port}`.
`connect_timeout_secs` (`1..300`) bounds the complete DNS and socket setup; a
timeout returns `504` before the server accepts the CONNECT stream. Apply the same
internal-network restrictions used for TCP unless UDP access is intentionally
different. `enable_udp_gso` batches equal-sized large client payloads into
Linux UDP super-packets without first copying them into one contiguous
userspace buffer. Small payloads continue through `sendmmsg`, where segmentation
overhead would outweigh the saved kernel work. It is independent of
`quic.enable_udp_gso`; keep it disabled until the target egress path has passed
a loss and throughput A/B test.

When `enable_bind = true` (opt-in, default `false`), HTTP/2 and HTTP/3 listeners accept `CONNECT-UDP Bind` (`*/*` wildcard sockets and concrete bound upgrades). `bind_max_contexts` (`1..=256`, default `64`) bounds simultaneously active compression contexts per bound UDP tunnel (distinct seen client Context ID history is bounded separately at `1024`). `bind_public_addresses` optionally specifies external IPv4/IPv6 addresses advertised in `Proxy-Public-Address` (at most one per address family; no private or listener IP is leaked when set), and `bind_local_addresses` optionally pairs internal host NIC bind addresses when behind NAT. Per-listener and per-account `udp_targets` CIDR/port restrictions and account `max_tunnels` quotas apply to bound UDP tunnels identically on both transports and revoke cleanly on `SIGHUP`.

## CONNECT-IP

```toml
[ip_proxy]
enabled = true
allow_targets = ["0.0.0.0/0", "::/0"]
deny_targets = [
  "127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
  "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
]
require_tun = false
uri_template = "/.well-known/masque/ip/{target}/{ipproto}/"
connect_protocols = ["connect-ip", "cf-connect-ip"]
tun_name = "masque0"
tun_mtu = 1280
tun_offload = true
ipv4_pool = "10.89.0.0/16"
ipv6_pool = "fd00:abcd::/64"
```

`allow_targets` and `deny_targets` are an independent destination ACL for
client IP packets on both HTTP/2 and HTTP/3. Deny takes precedence. Omitted
lists use the safe defaults above; denied packets are dropped before TUN
forwarding. IPv4-mapped addresses cannot bypass IPv4 rules. Source addresses
must still belong to the tunnel. Source-routing options and IPv6 routing
headers are rejected so a later hop cannot bypass the destination check.

To reach a private subnet, explicitly narrow `allow_targets` to the intended
subnet and remove any overlapping broad deny from `deny_targets`. For example,
`allow_targets = ["10.20.0.0/16"]` with `deny_targets = []` permits only that
subnet. Keep other private destinations excluded. Existing configurations that
omitted these fields will now reject private destinations after restart.
The host firewall is still needed for host-owned public addresses, protocol/port
restrictions, peer isolation, routing and NAT; the ACL does not discover host
interfaces or replace these controls.

HTTP/2 initial address/control delivery is also bounded by
`server.idle_timeout_secs`. A peer that withholds response credit is reset and
its lease and tunnel slot are released even before forwarding starts.

`connect_protocols` lists the accepted CONNECT-IP protocol identifiers. RFC
9484 registers `connect-ip`. The legacy format carries `cf-connect-ip` in
the HTTP/3 `:protocol` pseudo-header or in the HTTP/2 `cf-connect-proto`
field. Both identifiers are accepted by default. Set the list to
`["connect-ip"]` to require the RFC 9484 format.

`uri_template` is the server-side **path and query** template, not an absolute
URL. Standard `connect-ip` requests must match it completely, including any
trailing slash. The default full-tunnel request is
`/.well-known/masque/ip/*/*/`. A template variable that is present cannot be
empty; a variable omitted from the template means wildcard. Percent-encoded
wildcards (`%2A`) are also accepted.

Supported forms are literal paths, whole path segments `{target}` and
`{ipproto}`, literal or variable query values (for example,
`/vpn?t={target}&i={ipproto}`), and a final optional query expansion such as
`/vpn{?target,ipproto}` or `/vpn?user=bob{&target,ipproto}`. Each variable and query
parameter name may occur only once. Unknown request parameters, duplicate
parameters, extra path segments, unsupported template operators, and ambiguous
templates are rejected. `check-config` validates this syntax when standard
`connect-ip` is enabled. This is a supported subset of RFC 6570, not a
general-purpose URI Template implementation.

Standard `connect-ip` tunnels support unscoped `*/*` as well as scoped
IP/CIDR `target` filters and non-zero `ipproto` (`1` through `255`) filters.
When an account restricts `ip_targets` or the request carries a scope, the
server intersects the requested family with effective `ip_proxy` policy and
advertises narrowed `ROUTE_ADVERTISEMENT` ranges for the leased families
(returning `503` without allocating leases or sending `200` if no usable family
overlaps or if more than 256 routes would be needed); unscoped requests for
unrestricted accounts continue advertising the dual-stack default routes. Both
scoped tunnels and account-restricted CONNECT-IP tunnels enforce allowed
address and `ipproto` filters on egress and ingress packets while permitting
version-matched ICMP per RFC 9484 §4.6 / §4.7.3 and quoted out-of-scope or
policy-excluded router ICMP errors per RFC 9484 §6.
DNS hostnames in `target` and explicit `ipproto = 0` return an empty `501`
after authentication, while scopes completely denied by `ip_proxy` policy return
`403`, and malformed scope values return `400` — all before address allocation
or route installation. Existing authentication, source-address checks, pool
restrictions, and host firewall requirements still apply.

The deployed `cf-connect-ip` dialect retains its existing path behavior,
including the HTTP/3 `/` path and HTTP/2 authority-only request. Its path is not
interpreted as a standard scoped URI. Restrict `connect_protocols` to
`["connect-ip"]` when only standard URI semantics are wanted.

CONNECT-IP is Linux-only. Pools must not overlap host, container, VPN, or
upstream networks. The host is responsible for routing, forwarding, firewall,
and optional NAT outside the process. Disable the entire section when full IP
proxying is unnecessary; this also lets you remove `CAP_NET_ADMIN` from the
service. This requirement follows the CONNECT-IP protocol, not the listener's
authentication mode: client certificates alone do not require forwarding.

After starting the service, run:

```sh
sudo masque-server --config /etc/masque/masque.toml doctor
```

Startup reads only the hard `/dev/net/tun` and forwarding prerequisites and
reminds the operator to run `doctor`; it deliberately does not execute firewall
utilities from the capability-bearing daemon. A failed startup check is logged
without taking CONNECT and CONNECT-UDP down with optional CONNECT-IP egress.

`require_tun = true` changes device-creation failure into a fatal startup error,
before proxy listeners bind. It applies only when `enabled = true`; the default
`false` preserves best-effort startup for existing mixed-service deployments.
`check-config` remains side-effect-free and does not prove that a TUN can be
created. These settings require a restart, not SIGHUP.

Use `/readyz/connect-ip` to require local CONNECT-IP capability in a deployment
probe. It returns `503` if CONNECT-IP is disabled, no usable protocol or IP
pool is configured, TUN creation failed, or the process is not ready.
`/readyz` and systemd readiness still report listener/process readiness, so
optional CONNECT-IP failure does not take working CONNECT/CONNECT-UDP services
offline. Capability metrics are described in [Observability](observability.md).
Neither this endpoint nor `require_tun` verifies runtime TUN I/O, host
forwarding, firewall, NAT, routing, or end-to-end reachability. Continue to use
`doctor` and an external traffic probe for those checks.

## Validation and upgrades

The server validates authentication, congestion control, flow-control window
relationships, and platform requirements at startup. Treat a startup error as
a configuration defect rather than weakening validation.

The installer does not overwrite an existing configuration. Compare it with
the example shipped in every new release and add new fields deliberately.

### Upgrading from 0.1.8

Run the candidate binary with \`--config <PATH> check-config\` before restarting.
Existing listener arrays, Basic user tables and legacy scalar credentials work
without new fields. Save the original file alongside your rollback plan.
An older binary rejects new keys, even an explicit \`[dns]\` section.

- Omitted DNS settings select asynchronous resolution, IPv6 first. Test a
  hostname through the tunnel. For OS-specific name services or split DNS,
  set \`mode = "system"\` under \`[dns]\`, omit custom upstreams and CA settings,
  and restart. Address ordering still follows \`ip_strategy\`. Restart after
  changing system resolver files used by the async engine.
- CONNECT-UDP Bind remains disabled. For NAT, verify that the advertised
  address and dynamically allocated port can actually receive return traffic.
- On SIGHUP, removing a Basic account, replacing its password hash or changing
  its policy terminates affected active tunnels. Plan rotations accordingly.
- CONNECT-IP checks return traffic against the effective address policy.
  Test both directions. Review 1200-byte HTTP/3 listeners carrying IPv6 and
  see the [MTU guidance](#quic-and-udp) before relying on native DATAGRAMs.

The \`masque_features_v1=\` line in check-config and the support bundle feature
summary describe the file on disk. Counts refer to configured entries, so a
shared quota can appear on several listeners. A low-ceiling warning is a
configuration hint. Actual path MTU and peer limits require a live test.
