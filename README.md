# sluice-engines

Build scripts for the open-source VPN engines bundled with the Sluice macOS app.
This repository exists to meet the source-availability terms of the GPL: everything
needed to rebuild the shipped engine binaries from pinned upstream sources is here.

| Engine | Version | License |
|---|---|---|
| [OpenSSL](https://www.openssl.org/) | 3.5.10 (LTS) | Apache-2.0 |
| [strongSwan](https://www.strongswan.org/) (charon, swanctl) | 6.2.0 | GPL-2.0-or-later |
| [openfortivpn](https://github.com/adrienverge/openfortivpn) | 1.24.2 | GPL-3.0 (with OpenSSL exception) |

All engines are built as static, universal (arm64 + x86_64) binaries targeting macOS 15+,
with no Homebrew or other runtime dependencies.

## Requirements

- macOS on Apple Silicon or Intel, Xcode (or Command Line Tools)
- `curl`, `perl`, `make` (all ship with macOS)

## Build

```sh
scripts/build-all.sh        # everything below, then dist/
```

Or step by step:

```sh
scripts/fetch.sh            # download pinned sources, verify sha256
scripts/build-openssl.sh    # -> build/openssl/universal/{include,lib}
scripts/build-strongswan.sh # -> build/strongswan/universal/bin/{charon,swanctl}
scripts/build-tools.sh      # build-only m4/autoconf/automake -> build/tools (needed by the next step)
scripts/build-openfortivpn.sh # -> build/openfortivpn/universal/bin/openfortivpn
scripts/dist.sh             # -> dist/
sudo scripts/smoke-charon.sh  # optional: run charon as root, verify loaded plugins
```

Live test against a FortiGate (IKEv2 dial-up, PSK + EAP-MSCHAPv2): copy
`scripts/connect-test.env.example` outside the repo, fill it in, then
`sudo scripts/connect-test.sh <env-file> [--arch x86_64] [--hold] [--public-ip]`.

Live test against a FortiGate SSL-VPN with openfortivpn: same idea with
`scripts/connect-test-sslvpn.env.example` and
`sudo scripts/connect-test-sslvpn.sh <env-file> [--arch x86_64] [--hold] [--otp]`.

Each build script verifies its output: all architectures present, `minos` 15.0 in
every object, only system libraries linked, no build-machine paths compiled in.

charon includes one plugin of our own, [`plugins/sluice-dns`](plugins/sluice-dns/sluice_dns_plugin.c)
(GPL-2.0-or-later): it requests DNS configuration attributes from the gateway and
publishes them per IKE_SA as files under `/var/run/sluice/dns/` for the host app,
instead of changing system DNS itself. It also requests the gateway's split-tunnel
networks (`INTERNAL_IP4_SUBNET`, `INTERNAL_IP6_SUBNET`); when the gateway sends them,
the CHILD_SA's remote traffic selectors are narrowed to these networks. Some
gateways (FortiGate among them) answer `0.0.0.0/0` as traffic selector and announce
their networks only this way; stock strongSwan handles that only for IKEv1 (`unity`).

All paths compiled into the binaries (config files, plugin and module directories)
point into `/var/empty`; the host app supplies the real configuration at runtime
via `STRONGSWAN_CONF`. `pkg-config` is not required (a stub in `scripts/` stands in).
openfortivpn upstream ships only git tag archives, so its `configure` is generated
with autotools built from pinned GNU sources; no Homebrew is involved.

openfortivpn gets one patch, [`patches/openfortivpn`](patches/openfortivpn/): upstream
finds its ppp interface by the assigned address, and FortiGates often assign the same
one (default pool `10.212.134.200`), so with several tunnels up they all took the same
interface. With `pppd-ifname = pppN` the patched build starts Apple's pppd with
`unit N` and uses only that interface.

Pinned versions and checksums live in [`versions.env`](versions.env). A download whose
sha256 differs from the pinned value aborts the build.

Outputs:
- `build/<engine>/<arch>/` — per-architecture source tree and install prefix
- `build/<engine>/universal/` — merged universal result
- `dist/bin/` — `charon`, `swanctl`, `openfortivpn`: what the app bundles
- `dist/licenses/` — upstream license texts that ship next to the binaries
- `dist/BUILDINFO` — repository commit, build host (macOS, Xcode, SDK, clang),
  upstream sources with sha256, compiled-in runtime paths, binary hashes
- `dist/SHA256SUMS` — `cd dist && shasum -a 256 -c SHA256SUMS`

`sources/`, `build/` and `dist/` are not tracked.

## Signing check

The app signs the engines it bundles. To check they survive that, sign copies
the same way (hardened runtime, secure timestamp) and run the live tests on them:

```sh
scripts/sign-check.sh "Developer ID Application: Name (TEAMID)"   # or no argument: ad-hoc
sudo scripts/smoke-charon.sh --bin build/signed
```

`connect-test.sh` and `connect-test-sslvpn.sh` take the same `--bin` option.

## Licensing

- Build scripts, tests and docs in this repository: [MIT](LICENSE).
- [`plugins/sluice-dns`](plugins/sluice-dns/): GPL-2.0-or-later ([COPYING](plugins/sluice-dns/COPYING)),
  because it is linked into strongSwan's charon.
- [`patches/openfortivpn`](patches/openfortivpn/): GPL-3.0-or-later, like openfortivpn.
- Upstream engines keep their licenses; texts ship in `dist/licenses/`.
- The shipped binaries are combined works: `charon` (strongSwan GPL-2.0-or-later
  + OpenSSL 3 Apache-2.0) and `openfortivpn` (GPL-3.0 + OpenSSL 3) are distributed
  under the terms of **GPL-3.0**, the GPL version compatible with Apache-2.0.
  `dist/licenses/NOTICE` says so and points to the exact sources.
