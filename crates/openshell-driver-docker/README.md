# openshell-driver-docker

Docker-backed compute driver for local and remote OpenShell gateways.

The driver uses `bollard` to manage sandbox resources through the configured
Docker API socket. When `socket_path` is unset, it selects the first standard
local socket that responds to an API ping. An explicitly selected Docker driver
falls back to `/var/run/docker.sock` when no candidate responds.

When the gateway configures `[openshell.gateway.otlp]`, the in-process driver
exports spans to the same OTLP collector, over its configured protocol, as
`openshell-driver-docker`. The standalone driver accepts
`OPENSHELL_OTLP_ENDPOINT` and `OPENSHELL_OTLP_PROTOCOL`, with
`OPENSHELL_OTLP_CA_FILE`, `OPENSHELL_OTLP_CERT_FILE`, and
`OPENSHELL_OTLP_KEY_FILE` for an `https://` collector, continues W3C trace
context from gateway RPC
metadata, and flushes spans during graceful shutdown. When
`[openshell.gateway.otlp.agent]` is enabled, the driver also sets
`OPENSHELL_OTLP_AGENT_ENDPOINT` on the supervisor container, plus
`OPENSHELL_OTLP_AGENT_PROTOCOL` for a non-gRPC collector, which starts the
agent trace relay. The standalone driver takes them as `--otlp-agent-endpoint`
and `--otlp-agent-protocol`.

## Connected Folders

Connected folders attach host folders to a running sandbox without a restart.
They are read-only unless the gateway's attach explicitly says otherwise (see
Read-write below). They are off by default and independent of `enable_bind_mounts`:

```toml
[openshell.drivers.docker]
enable_connected_folders = true

[openshell.drivers.docker.connected_folders]
allowed_roots = ["/Users/dev"]
# denied_paths = ["/Users/dev/work/secrets"]
# helper_image = "alpine:3.22@sha256:..."   # must be digest-pinned
```

With the feature enabled, every new sandbox gets a driver-owned bind of
`/var/lib/openshell-connected/<sandbox_id>` (inside the Docker daemon's mount
namespace) at `<workspace>/connected`, read-only with `rslave` propagation.
`AttachConnectedFolder` runs a short-lived privileged helper container
(`--privileged --pid=host --network none`, fixed script, values passed as argv)
that binds the open host directory into a private stage, remounts it read-only,
and verifies its identity before moving it into the share. The sandbox sees
`<workspace>/connected/<name>` immediately. Detach lazily unmounts it.

Read-write: `DriverConnectedFolder.read_only` is absent or true for a
read-only mount. Only an explicit `false` makes the helper skip the read-only
remount (mode `rw`); the staged mount is still verified, by identity and
(on Docker Desktop) by virtiofs share, and the mount inside the sandbox must
come through writable. Attaching a folder again in the other mode replaces the
mount. The gateway decides whether read-write is allowed
(`connected_folders.allow_read_write`); the driver only honors the flag and
never restores it: replay (start, recreate, gateway restart) always attaches
read-only, whatever the request carried. Host path policy, the no-symlink rule
and the bind-source validation are the same in both modes.

A busy folder (a process in the sandbox still holds a writable fd or working
directory under it) makes the non-lazy unmount fail, so the driver stops the
workload and retries; the attach then reports `live = false`. When replay at
the start of an already running (retained) sandbox does this, the start
restarts the workload through the normal stopped-start path. If that restart
fails, the start fails with `workload_stopped_for_connected_folder`; it never
reports a start with no workload behind it.

Policy, enforced by the driver at attach and on every replay:

- The path must be absolute and canonical, strictly under an allowed root.
- denied: each root itself, `<root>/Library`, every top-level dot-directory
  under a root, configured `denied_paths`, and any ancestor of a denied path
  (case-insensitive).
- inside the daemon, `realpath` of the source must equal the requested path,
  so symlinked paths are refused.

On Docker Desktop the daemon path is `/run/host_virtiofs/<path>`, the raw
virtiofs file share, not the `/host_mnt` `fakeowner` layer: Landlock denies
every open through `fakeowner`, so a sandboxed agent could not list or read a
folder bound from it. Only Docker Desktop shared paths work, and they must be
canonical macOS paths (`/private/tmp/...`, not `/tmp/...`; `/tmp`, `/var` and
`/etc` are refused). The helper requires a virtiofs share for every allowed
root at startup and for the folder at attach (otherwise `failed_precondition`,
with no fallback to `/host_mnt`), and after binding checks the mount's device,
root and file system type in the daemon's and the sandbox's mountinfo. A
mismatch unmounts the folder and fails the attach. Native Linux daemons bind
host paths as they are.

The gateway persists folders in `SandboxSpec.connected_folders`. Before start
or reconnect, the driver removes mounts absent from that list and rechecks
the remaining mounts against policy. Sandboxes created before the feature was
enabled return `recreate_required` on attach. Delete removes the share directory.
If the startup self-test fails, the driver disables connected folders and
refuses attach requests.

## Runtime Model

Caller driver config is disabled by default. Existing volumes require
administrator-controlled approval labels; raw bind mounts have no supported
label resolver and are denied under enforcement. GPU devices are temporarily
exempt. Inspect labels again before launch, restart, and during reconciliation.
See [resource admission configuration](../../docs/how-it-works/gateways/configuration.mdx#external-resource-admission).

The driver creates two containers for each sandbox:

- `openshell-sandbox` is PID 1 in the workload container. It owns the workload
  process tree, seccomp notification broker, mandatory Landlock baseline,
  binary identity, exec/signal/wait/PTY operations, and loopback forwarding.
- `openshell-supervisor` runs in a separate companion container. It owns the
  gateway session, policy engine, credentials, interception CA, SSH relay, L7
  inspection, DNS policy, and external upstream connections.

Both containers are non-root, request no capabilities, and set
no-new-privileges. A shared named volume carries the authenticated Unix socket
and sandbox bootstrap material. A second supervisor-only volume carries the
supervisor JWT and gateway client credentials and is never mounted into the
workload.

The workload uses `network_mode=none`. Its seccomp user-notification broker
mediates every supported TCP and DNS operation, attributes it to the calling
binary, and sends the request across the private channel. The supervisor
authorizes the request before it opens an upstream connection. Docker's absent
workload network is the mandatory outer fence if mediation fails or is
bypassed. The trusted supervisor companion originates approved egress. Its
operator-owned `supervisor_network_mode` defaults to `host`. Set `bridge` to
run the supervisor on Docker's bridge network; `auto` also selects host.

The driver copies the configured sandbox binary into the stopped workload
through the Docker archive API. No workload launch depends on a host bind
mount or a tool supplied by the workload image, so the same path works with
local, remote, and VM-backed Docker daemons.

When restarting after the main process exits, the workload container may still
be running to retain control access. A new session with a newer authentication
epoch stops that container before rotating the sandbox bootstrap, TLS material,
runtime descriptor, and supervisor credentials together. The container and its
workspace volume are retained. A same-image gateway restart can re-adopt the
verified live dedicated supervisor for the current generation. If the companion
is missing, stopped, or fails verification, the driver refuses the retained start
before folder replay. The authenticated boundary owns the freeze and termination
deadline. Stale session requests cannot stop the active workload.

## Corporate Proxy Egress

`[openshell.drivers.docker]` accepts the operator-owned corporate proxy fields
`https_proxy`, `no_proxy`, `proxy_auth_file`,
`proxy_auth_allow_insecure`, `proxy_connect_by_hostname`, and
`proxy_ca_bundle`. Sandbox environment, image contents, and per-sandbox driver
configuration cannot select or override them.

The driver validates the proxy URL and cross-field relationships at gateway
startup. It bounded-reads proxy credentials and the PEM CA bundle before use.
Missing, unreadable, empty, oversized, malformed, or certificate-free CA files
fail closed. An `http://` proxy can use the bundle for intercepted destination TLS.
Omit `https_proxy` to use the bundle as additional trust for direct,
inspected connections to private upstreams.

For each supervisor launch, Docker copies the credential and CA contents into
the existing supervisor-only named volume. It passes only the fixed container
paths `/.openshell/supervisor/upstream-proxy-auth` and
`/.openshell/supervisor/upstream-proxy-ca-bundle.pem` to the supervisor. It
does not bind-mount the gateway-host files, which preserves remote-daemon
support and keeps host paths out of workload container metadata.

The supervisor trusts the configured CA for its TLS connection to an HTTPS
proxy and for destination certificates re-signed by a TLS-intercepting proxy.
With no proxy URL, the driver stages the direct CA bundle together with any
gateway-configured additional destination CAs and passes it through the
supervisor's `--additional-ca-bundle` option. The supervisor includes these
anchors in the generated trust bundle used by workload processes.

## Identity and Workspace

Before creating the workload, the driver pins the image ID and reads its
passwd/group databases through a stopped metadata container. It resolves the
admitted policy identity, or the image `Config.User` fallback, into one exact
non-root UID, primary GID, and supplementary-group set. Docker launches
`openshell-sandbox` with that identity, and the sandbox uses the same identity
for every canonical and exec process. UID or GID zero and unresolved symbolic
identities are rejected.

An absolute OCI working directory becomes the workspace. An empty, root (`/`),
or explicit `/sandbox` declaration uses `/sandbox`. Any other workdir must
already exist without symlink components. The resolved identity must be able to
traverse every parent and write and enter the workdir; OpenShell does not
change its ownership or mode.

Image `VOLUME` declarations and user mounts must not cover the workdir, one of
its parents, or the reserved `/.openshell` runtime/channel tree. OpenShell asks
the kernel to validate access under the final identity, so POSIX ACL and host
LSM decisions remain authoritative.

## Container Contract

| Setting | Purpose |
|---|---|
| Exact non-root `user` and `group_add` | Gives sandbox and workload the same immutable UID/GID/group identity required for capability-free observation. |
| `cap_drop = ALL`, no `cap_add`, no-new-privileges | Prevents either container from acquiring Linux capabilities. |
| Docker default seccomp and AppArmor profiles | Retains runtime hardening; startup confirmation fails closed if nested seccomp notification is unavailable. |
| `network_mode = none` on the workload | Removes direct external routes. |
| `network_mode = host` on the supervisor | Lets the trusted supervisor reach the gateway's primary loopback listener and originate approved upstream connections. |
| `restart_policy = no` | Keeps canonical main-process exit terminal. |
| `PidsLimit` | Applies the configured sandbox PID budget. Omit `sandbox_pids_limit` to use OpenShell's default. Explicit zero is invalid. |
| Private named volumes | Separate volumes carry sandbox bootstrap keys, the runtime-initiated Unix socket, and supervisor-only credentials. The supervisor mounts bootstrap keys read-only and only the socket volume writable. |
| In-memory `/run/openshell-supervisor-ca` tmpfs | Holds only the public supervisor CA certificate and trust bundle without making all of `/run` writable. |
| CDI GPU request | Assigns the exact validated CDI devices requested by driver config or count-based selection. |

New containers dial the supervisor at `/.openshell/channel/control/supervisor/control.sock`.
The runtime remains the TLS/gRPC server; the supervisor verifies its pinned
identity and supplies the existing bearer credential. Saved descriptors retain
the legacy Unix listener for existing containers, including across restart.
New generations require matching supervisor and sandbox runtime binaries.

## Stop, Start, and Delete

Set `persist_workspace = true` in `[openshell.drivers.docker]` to give newly
created default `/sandbox` workspaces a driver-owned local volume. The setting
defaults to false and does not migrate existing writable-layer workspaces.
Custom working directories and image-declared volumes overlapping `/sandbox`
are rejected when enabled. Initialization prepares the workspace ownership;
it does not copy the image's workspace contents into the volume.

The driver records and rechecks the volume identity and workload UID/GID before
restart, including when external resource admission is disabled. Stop retains
the data. Explicit sandbox deletion removes the owned workspace volume and
reports removal failures. Startup orphan cleanup retains workspace volumes
without a workload; an interrupted create requires explicit recovery/removal.
This option advertises the optional workload update capability. The gateway's
separate `enable_sandbox_updates` setting must also be enabled to accept updates.

Persistence ownership comes from `workspace-storage.json` in the protected
per-sandbox driver directory, bound into the private bootstrap and runtime
descriptor. It records the namespace, sandbox, workload UID/GID and exact volume
identity. Container labels do not select persistent storage or authorize volume
admission, updates or removal. All caller template labels retain their existing
meaning, including generic and Docker-specific workspace label names.

### Stopped Workload Image Updates

The Docker updater implements the existing configuration-update RPC for
image-only changes on stopped, persistent `/sandbox` workspaces. Source and
target images must already be cached locally and declare no image volumes. The
target must declare an explicit numeric `USER UID:GID` matching the recorded
non-root workload identity. Symbolic users/groups, UID-only users, and an absent
`USER` are rejected before replacement; update preflight does not resolve image
accounts. Command and environment changes are unsupported.

The update replaces the stopped workload container while preserving the native
sandbox ID and owned workspace volume. It refreshes the private runtime evidence
for the replacement; it does not change the trusted sandbox or supervisor images.
A private operation record lets the same accepted operation resume after an
interruption. Start refuses an unfinished update. Stop and startup reconciliation
retain its data and runtime resources; explicit Delete removes its owned storage.
Retry through the gateway to finish the accepted update before starting it.
The operation never starts the workload or rolls back workspace data implicitly.

#### Live Driver Integration Test

The opt-in test below uses a real Docker daemon and isolated, uniquely labeled
stopped containers and a workspace volume. It checks numeric/symbolic identity
refusal, A-to-B replacement, retained file bytes, replay, and recovery after an
accepted update loses its source container. Cleanup verifies ownership and never
forces removal. This is driver integration coverage; gateway authorization,
supervisor startup, and authenticated workload operations still require E2E.

From the repository root, prepare the four local test images:

```shell
for version in A B BAD SYMBOLIC; do
  case "$version" in
    BAD) fixture_user=2000:2000 ;;
    SYMBOLIC) fixture_user=other:other ;;
    *) fixture_user=1234:1235 ;;
  esac
  docker build --network=none --build-arg VERSION="$version" \
    --build-arg WORKLOAD_USER="$fixture_user" -t "openshell-image-update-test:$version" \
    crates/openshell-driver-docker/tests/fixtures/image-update
done

OPENSHELL_DOCKER_UPDATE_IMAGE_A=openshell-image-update-test:A \
OPENSHELL_DOCKER_UPDATE_IMAGE_B=openshell-image-update-test:B \
OPENSHELL_DOCKER_UPDATE_IMAGE_BAD=openshell-image-update-test:BAD \
OPENSHELL_DOCKER_UPDATE_IMAGE_SYMBOLIC=openshell-image-update-test:SYMBOLIC \
cargo test --locked -p openshell-driver-docker --lib \
  live_stopped_image_replacement -- --ignored --nocapture
```

The Docker CLI must be on `PATH` and use the same daemon as the SDK. On Docker
Desktop, set `DOCKER_HOST` to the socket reported by `docker context inspect`.

For authenticated gateway/supervisor qualification, including SSH exec,
replacement, gateway restart, interrupted credential-publication repair and
complete API deletion, run the separate
[Docker update testkit suite](../../tests/suites/features/docker-updates/README.md).

Stop terminates the supervisor companion, allowing it 10 seconds to stop the
workload, and stops the workload container without removing it. Docker retains
the workload writable layer and attached
volumes. Start stages a fresh sandbox bootstrap bundle, restarts that workload,
and creates a new supervisor companion. A durably stopped sandbox stays stopped
across gateway restarts.

Delete force-removes both containers, the driver-owned runtime volumes, and the
host-private runtime descriptor. Missing or altered descriptor and channel resources
fail closed; the driver does not run an older combined-supervisor layout.

## Driver Config Mounts

The gateway forwards the `docker` block from `--driver-config-json`. Supported
mount types are:

- `bind`: an absolute daemon-host path, allowed only when
  `[openshell.drivers.docker].enable_bind_mounts = true` and label admission
  is explicitly disabled.
- `volume`: an existing named volume. The driver never creates or removes a
  user-supplied volume. Bind-backed local volumes require
  `enable_bind_mounts = true`.
- `tmpfs`: an in-memory filesystem with optional size and mode.

Host bind mounts are disabled by default because they expose daemon-host paths
to sandbox requests. User bind and volume mounts are read-only by default.
Targets must be absolute, normalized paths and cannot overlap the workspace
root or OpenShell control paths.

Example:

```shell
docker volume create openshell-work

openshell sandbox create \
  --driver-config-json '{"docker":{"mounts":[{"type":"volume","source":"openshell-work","target":"/sandbox/work"}]}}' \
  -- claude
```

## Sandbox binary and supervisor image

Set `sandbox_runtime_path` to the host path of the static Linux
`openshell-sandbox` binary. Use the same OpenShell release or commit as
the gateway and supervisor. The driver checks the ELF header only and
cannot detect a version mismatch.

The standalone driver's `--sandbox-runtime-path` flag overrides the TOML
setting. Restart the driver after replacing the file.

Docker reads the file at startup and stages those bytes in each workload.
The deprecated `supervisor_bin` alias is still accepted. Setting both keys
is an error.

`sandbox_runtime_image` and `OPENSHELL_SANDBOX_RUNTIME_IMAGE` no longer supply
the sandbox binary. The driver still accepts the key so an existing table
starts, ignores it with a warning when `sandbox_runtime_path` is set, and
reports it in the error when `sandbox_runtime_path` is missing.

`supervisor_image` supplies `/openshell-supervisor` in the companion container.

## Gateway session and TLS

`OPENSHELL_ENDPOINT` and gateway authentication material are injected only into
the supervisor companion. The workload never receives the sandbox JWT, gateway
client TLS key, policy authority, or interception CA private key.

When no endpoint is configured, the supervisor connects to
`127.0.0.1:<gateway-port>`. Set `grpc_endpoint` when the gateway is not on the
Docker daemon host. A configured HTTPS server certificate must include the
endpoint host in its subject alternative names.

In host mode, the driver publishes host loopback as the backend address for
`host.openshell.internal`. Policy DNS resolves that reserved name through the
mediated path, so policies can reach host services without a Docker bridge,
container DNS alias, or another gateway listener.

For HTTPS endpoints, the supervisor receives only the gateway CA and
uses its sandbox-scoped bearer token to authenticate RPCs. User client
certificates and private keys are not delivered to either container.

Host mode on Docker Desktop requires host networking enabled in Settings.
For bridge mode or a gateway endpoint using `host.docker.internal`, the driver
resolves Docker's `host-gateway` once during initialization and caches it.
A temporary container runs `--help` from the immutable supervisor image with
no network, no capabilities, no privilege escalation, and a read-only root
filesystem. The driver downloads Docker's generated `/etc/hosts` through the
archive API, preferring a unique IPv4 address and otherwise a unique IPv6
address. Resolution has a 30-second timeout; forced cleanup has a separate
10-second timeout and runs after success or failure.

The driver uses the selected address for both host aliases and the runtime
descriptor's trust pin; workload DNS and hosts files cannot select it. Host
mode with other gateway endpoints retains its gateway-address pin. An explicit
operator-owned `host_gateway_ip` overrides discovery and skips the temporary
container. No supervisor changes or per-sandbox discovery are required.

When `grpc_endpoint` is omitted, bridge mode uses `host.docker.internal` on
Desktop or for a wildcard gateway listener, and the concrete bind address for
other non-loopback Linux listeners. The port is the gateway bind port; remapped
container publications require an explicit endpoint. Native Linux loopback-only
listeners cannot serve a bridge supervisor and produce an actionable error.
Explicit endpoints retain TLS verification and are never rewritten; bridge
rejects loopback/unspecified endpoint addresses. Host services bound only to
loopback are also unreachable from a native Linux bridge supervisor.

The selected network mode does not change the sandbox's mandatory Landlock
and seccomp qualification.

The supervisor owns these security-critical variables:

- `OPENSHELL_ENDPOINT`
- `OPENSHELL_SANDBOX_ID`
- `OPENSHELL_SANDBOX`
- `OPENSHELL_SANDBOX_TOKEN_FILE`
- `OPENSHELL_SSH_SOCKET_PATH`
- `OPENSHELL_MAIN_PROCESS_SPEC`
- `OPENSHELL_TLS_CA` when HTTPS is enabled

Template and sandbox environment is encoded in the protected bootstrap and
exposed only to workload children. Workload input cannot override
security-critical supervisor variables.

## Launched mode

```text
openshell-driver-docker serve --bind-socket <path> --expected-peer-pid <pid> --log-level <level>   < table.toml
openshell-driver-docker preflight                                                                  < table.toml
```

The gateway passes the `[openshell.drivers.docker]` table on stdin and gateway metadata in a `Configure` call (`proto/driver_launch.proto`). `settings_from_table` in `src/launch.rs` is the only place the table is parsed and validated.

`serve` resolves the Docker socket from `socket_path`, then `DOCKER_HOST` and the usual locations, and pings it before it binds. The ping gets 20 seconds, so the gateway, which waits 30 seconds for a driver to start, receives the report instead of killing the driver. It exits 69 when Docker is not reachable and 78 when the table is invalid. Until `Configure` succeeds, both gRPC services (`ComputeDriver` and `ComputeDriverConfigurationUpdates`) return `UNAVAILABLE` and the driver creates no volumes, networks or containers. `preflight` validates the table without contacting Docker.

The gateway supplies the CA, the admission policy, its listener address, the supervisor image override, destination trust, and OTLP settings through `Configure`, so the table rejects `guest_tls_ca`, `allow_driver_config` and `resource_admission`. `grpc_endpoint` remains an optional override, and an `https://` endpoint needs the gateway CA.
