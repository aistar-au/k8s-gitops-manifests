# Disposable Jellyfin and Transmission API fixture

`application-integration.yml` runs the actual reusable application bases and
their immutable publisher images in a single-node kind cluster. Its overlay
replaces only storage, placement and CI memory limits, and adds a temporary
Transmission configuration and HTTP client. Jellyfin is limited to 2 GiB and
Transmission to 512 MiB in this lane. NFS is not part of this fixture.

The workflow generates synthetic alphanumeric credentials after creating the
cluster. The application and client consume them through a runtime-created
Secret. Client requests read credentials inside the pod; neither credentials nor
CSRF tokens enter command arguments, artifacts or printed request headers. The
409 response body also stays in the client because it contains the CSRF token.
Cleanup removes the cluster, credential files and isolated kubeconfig even when
a preceding assertion fails.

Required observations are:

1. Current-generation, available single-replica Deployments for both apps.
2. Jellyfin `/health` returns `Healthy`; `/System/Info/Public` reports the pinned
   release family, the Jellyfin product and an incomplete startup wizard from
   the empty configuration volume.
3. Transmission returns HTTP 401 without credentials and with an incorrect
   password, then HTTP 409 for valid credentials without a CSRF token.
4. Resubmitting with the returned token gives valid JSON-RPC 2.0 responses for
   `session_get`, `torrent_get` and `session_stats`. The session reports its
   expected release, no peer discovery/automatic forwarding, an empty torrent
   inventory and zero downloaded/uploaded bytes.

The fixture never calls `torrent_add`, `torrent_start`, `session_set`, a tracker,
or a port-test service. DHT, PEX, LPD, UPnP/NAT-PMP, watched-directory loading,
automatic starts and blocklists are disabled in the CI seed. The seed uses the
pinned publisher's settings-file naming convention; the publisher's ordinary
init service supplies authentication from the Secret. The RPC assertions use
Transmission 4.1's JSON-RPC 2.0 protocol and snake_case fields rather than the
older 4.0 protocol.

Evidence includes the exact checkout SHA, tool/server versions, image IDs,
readiness, HTTP status observations and selected nonsecret API fields. A green
result establishes isolated startup, service connectivity and these read-only
API behaviors. It does not establish playback/transcoding, torrent transfers,
NFS semantics, restart persistence, production credentials, ingress/TLS or a
live deployment.

Source references:

- [Transmission 4.1.4 RPC specification](https://github.com/transmission/transmission/blob/4.1.4/docs/rpc-spec.md)
- [Pinned publisher init service](https://github.com/linuxserver/docker-transmission/blob/4.1.4-r0-ls371/root/etc/s6-overlay/s6-rc.d/init-transmission-config/run)
- [Pinned publisher settings defaults](https://github.com/linuxserver/docker-transmission/blob/4.1.4-r0-ls371/root/defaults/settings.json)
- [Jellyfin public system endpoint](https://github.com/jellyfin/jellyfin/blob/v12.4/Jellyfin.Api/Controllers/SystemController.cs)

Local static checks:

```sh
kustomize build tests/kubernetes/applications
bash -n tests/kubernetes/applications/verify.sh
actionlint .github/workflows/application-integration.yml
```

Actual execution requires the disposable Docker/kind runner. Shell parsing or
rendering alone cannot produce a runtime PASS.
