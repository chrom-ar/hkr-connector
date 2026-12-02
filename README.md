# hkr-connector

Lets [HKr](https://app.hkr.chrom.ar) test a network from the inside:
intranet hosts, internal web apps, cameras, printers, NAS boxes, anything
the cloud cannot reach.

You run it on one Linux machine inside the network. It opens **one
outbound connection to HKr on port 443** and nothing else: no inbound
port, no VPN. HKr drives a toolbox container through it, the same agent
and tools HKr uses on the internet, and findings and evidence appear in
HKr as for any scan.

It is visible, operator-run and revocable. It is not an implant: it does
not hide, persist on its own or spread. This repository is public so you
can read exactly what it does before you run it. See
[docs/security.md](docs/security.md).

## What you need

- Linux 5.16 or later, amd64 or arm64.
- Docker or Podman.
- `iproute2`, `nftables` and `util-linux`, which most distributions ship.
- Root, because it creates the toolbox's network and fences it.
- Outbound HTTPS to HKr. `HTTPS_PROXY` is honoured.
- For now, outbound HTTPS to Amazon ECR to pull the toolbox image. A later
  version relays the image through the one connection.

## Use

1. **Add the network in HKr**, under *Domains → Test an internal network
   instead*. Name it, give its internal domain (say `corp.internal`), and
   list anything to leave out.
2. **Create an enrollment command** on the network's page and run it on
   the machine:

   ```sh
   sudo hkr-connector enroll --url https://app.hkr.chrom.ar --token …
   ```

   The token is shown once and lasts an hour.
3. **Start it:**

   ```sh
   sudo hkr-connector run
   ```

   It reports to HKr what it can reach: every private segment this machine
   is on, minus what you left out. HKr shows that as the record of what you
   authorized. Launch scans from HKr.

| Command | What it does |
|---|---|
| `hkr-connector status` | Shows which network it serves and the HKr key it trusts |
| `hkr-connector version` | Prints its version |

**Revoking** it in HKr stops it at once; it exits with status 3.

## What it enforces

- **The boundary.** The toolbox reaches only the segments the connector
  reported, never what you excluded, never the internet. HKr's own
  traffic goes through the connector.
  - The rules live in the toolbox's own network namespace, outside its
    control: it has no `CAP_NET_ADMIN`.
  - Every refused packet is reported to HKr.
  - The full ruleset is `netplumb.Ruleset`; `nft list ruleset` inside the
    toolbox's namespace shows it live.
- **Nothing inside the boundary is narrowed.** HKr tests as an attacker
  inside would, short of causing damage.

## Development

```sh
make check   # gofmt, vet, go test -race ./...
docker run --rm --privileged -v "$PWD":/src -w /src golang:1.27 make netns-deps netns
             # the boundary itself, as root in Linux
```

The wire protocol is in [docs/protocol.md](docs/protocol.md). The
end-to-end acceptance runbook is in [docs/acceptance.md](docs/acceptance.md).
