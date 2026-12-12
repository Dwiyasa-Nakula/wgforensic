# Rosenpass S7 pilot: pinned implementation research

Research date: **3 November 2026**. This source note specified the lab pilot before its execution later that day. Keep the resulting Rosenpass run separate from the retained 30 October WireGuard evidence and from the held-out lifecycle matrix.

**Subsequent execution:** The user completed the [guest pilot](../results/rosenpass-20261103-234948/pilot-findings.md) after this source research. The native archive digest matched GitHub metadata, version 0.2.3 ran, and initial integration plus a second installed PSK epoch were observed. This source note remains the pinned implementation reference.

## Release and provenance

The official release page identifies **v0.2.3** as latest. Its release commit is **`512fe426be9281366d92a910d391fe8ddd72bd10`**; the commit's changelog dates the release to **3 August 2026**. Pin the tag and full commit rather than following `main` or `latest`. [Release](https://github.com/rosenpass/rosenpass/releases/tag/v0.2.3), [release commit](https://github.com/rosenpass/rosenpass/commit/512fe426be9281366d92a910d391fe8ddd72bd10).

The upstream Ubuntu guide describes a prebuilt x86-64 tar containing `bin/rosenpass` and `bin/rp`, with WireGuard as its runtime dependency. However, its actual download example is still **v0.2.2**; do not copy that version while claiming a v0.2.3 experiment. Source-build prerequisites listed there include libsodium headers, clang, cmake, pkg-config, build tools, Git and Rust. Prefer the static release binary for this small pilot to avoid a large build tree. [Official Ubuntu guide](https://rosenpass.eu/docs/rosenpass-tool/guides/ubuntu/).

**Download metadata update:** GitHub assets/API endpoints could not be retrieved in the assistant session. The user's subsequent guest-side preparer fetched official metadata and reported the exact native asset **`rosenpass-x86_64-linux-0.2.3.tar`**, alongside a distinct x86-64 Linux OCI image. [The failed preflight record](../results/rosenpass-preflight-20261103-233839/findings.md) documents that observation and the corrected native-only selector. No archive hash or installed binary was established by that first attempt. The downloader saves official release metadata, verifies size and any available published/independently supplied SHA-256, and records binary hash/version; it must not substitute the container image. A digest from the same GitHub metadata establishes consistency with that release record, not independent publisher-signature authentication. [Official release](https://github.com/rosenpass/rosenpass/releases/tag/v0.2.3).

## Core binary versus frontend

For the pinned release, `rosenpass` implements key exchange and can send output to a file and/or a WireGuard peer. Its `rp` frontend is a **Bash script** managing a WireGuard interface; the evolving main-branch README describes a different frontend implementation. This pilot should use the core binary with explicitly created namespaces/interfaces to keep the topology controlled. `rp`'s adjacent-port convention (Rosenpass N, WireGuard N+1) does not apply to independently configured core-binary/WireGuard ports. [Pinned README](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/readme.md).

The pinned CLI derives `--version` from Cargo metadata version `0.2.3`; capture its actual output and check the version token rather than assuming a full exact line. The release source confirms these commands and an optional `exchange --config-file PATH` output for the parsed configuration. [Pinned CLI](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/src/cli.rs), [Cargo metadata](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/Cargo.toml).

## Verified CLI forms

Use `secret-key`; `private-key` is a deprecated compatibility alias in this release. `outfile` and `wireguard` output directives can both be specified for one peer. [Pinned argument parser](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/src/config.rs).

Generate independent Rosenpass identities:

```bash
rosenpass gen-keys --secret-key "$private/client.sk" --public-key "$public/client.pk"
rosenpass gen-keys --secret-key "$private/server.sk" --public-key "$public/server.pk"
```

After separately creating two namespaces and their WireGuard peers, start the responder first. These example addresses/ports are proposed **lab choices**, not Rosenpass defaults:

```bash
ip netns exec "$server_ns" "$rosenpass_bin" exchange \
  public-key "$public/server.pk" secret-key "$private/server.sk" \
  listen 172.31.253.2:9999 \
  peer public-key "$public/client.pk" \
  outfile "$private/server.psk" wireguard wg0 "$client_wg_public"

ip netns exec "$client_ns" "$rosenpass_bin" exchange \
  public-key "$public/client.pk" secret-key "$private/client.sk" \
  listen 172.31.253.1:9999 \
  peer public-key "$public/server.pk" endpoint 172.31.253.2:9999 \
  outfile "$private/client.psk" wireguard wg0 "$server_wg_public"
```

Run these as separate subprocesses, not sequential blocking foreground commands. Omit the `wireguard ...` suffix for standalone-only key exchange; then an explicit `wg set wg0 peer PUBLIC preshared-key FILE` step installs the resulting file. The key files in `gen-keys` are Rosenpass identities; `$client_wg_public` and `$server_wg_public` must be the separately generated **WireGuard** public keys. [Pinned CLI](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/src/cli.rs), [pinned parser](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/src/config.rs).

The implemented [pilot runner](../scripts/run-rosenpass-netlab.py) uses `172.31.254.1/2` rather than the illustrative `172.31.253.1/2` above, matching the earlier WireGuard development topology. Both are proposed isolated lab address choices; use the canonical [pilot tutorial](rosenpass-pilot.md) when running the wrapper.

## Output handling and successful-exchange checks

The pinned application writes the negotiated key as base64 to `outfile`. Its normal stdout notification contains a peer identifier, output pathname and the reason **`exchanged`** or **`stale`**, not the generated secret. Direct WireGuard integration starts `wg set ... preshared-key /dev/stdin` and passes the key through stdin; the child completes asynchronously. A stale-key event writes a fresh random replacement, so file existence alone does not establish successful exchange. The application truncates/overwrites output files; readers must tolerate partial writes and rotation races. [Pinned output implementation](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/src/app_server.rs).

Recommended instrumented acceptance checks (pilot design, not an upstream guarantee):

1. Use a root-owned mode-700 temporary directory under `/run` and `umask 077` for all secrets/PSK outputs. Keep exported public artifacts elsewhere.
2. Require an `exchanged` notification from both processes. Decode both PSK files as exactly 32 bytes, compare them in process memory, and retry transient mismatches/partial reads.
3. Capture native `wg show wg0 preshared-keys` **only into memory** in each namespace. Verify both installed keys equal the negotiated outputs; never print, log, hash or export these secret values. Export booleans and observation times only.
4. Keep WireGuard interfaces down until that first verified shared key is installed. Then bring them up, generate a controlled tunnel workload, and corroborate the resulting WireGuard handshake/counters on both endpoints. This avoids claiming that an earlier unprotected-by-Rosenpass session proves integration.
5. If testing rotation, record at least two distinct negotiated-key epochs using transient in-memory comparison and repeat the installed-key equality check. Do not equate an output-file write with successful WireGuard installation.

Normal output statements inspected here do not expose the PSK. This is not a proof covering every error/debug path: constrain `RUST_LOG`, avoid shell tracing, and capture only required process logs. Startup code initializes the logger and libsodium before CLI execution. No separate memlock CLI prerequisite was established by the inspected startup code; memory-locking/allocation behavior was not fully inspected and must not be assumed. [Pinned main](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/src/main.rs).

## Rotation and algorithm claims

Pinned protocol constants are responder rekey **120 s**, initiator rekey **130 s**, and key rejection **180 s**. Actual observations can differ because of scheduling, handshake progress and retransmission. A 150–180 second observation window is a pilot target, not a promise that a second epoch will occur; record failure/timeout honestly. [Pinned protocol](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/src/protocol.rs).

The pinned KEM implementation uses **Classic McEliece 460896** for static identities and **Kyber512** for ephemeral exchange through liboqs. Do not relabel this release's Kyber implementation as a verified FIPS ML-KEM implementation or claim that observing a working connection proves post-quantum security. [Pinned KEM implementation](https://raw.githubusercontent.com/rosenpass/rosenpass/v0.2.3/rosenpass/src/pqkem.rs).

## Evidence for S7

Proposed exported observations: release metadata and binary hash/version/help; command/configuration paths with no secret contents; public-key file hashes/sizes; per-process public notifications; outer UDP PCAP with separate Rosenpass and WireGuard port labels; interface IP/routes; public WireGuard runtime state; boolean PSK equality/installation checks; controlled workload results; UTC events and acquisition metadata. Store Rosenpass source/configuration/packet observations separately from the existing WireGuard parser's classifications. Unknown UDP traffic on the Rosenpass port is not automatically proof of Rosenpass protocol authentication.

Use the same workload and comparable windows for a plain-WireGuard control and Rosenpass-assisted run. Keep this a versioned **S7 development pilot**, not a held-out lifecycle result. This provides a forensic artifact comparison; it does not establish protocol cryptographic security or guarantee recovery of secrets from arbitrary memory images.
