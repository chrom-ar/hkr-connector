# hkr-connector

[Español](README.es.md)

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

- Linux 5.16 or later, amd64 or arm64. For now HKr's toolbox runs on
  amd64 only: on arm64, such as a Raspberry Pi or an Apple Silicon Mac,
  the connector installs and enrolls, but HKr cannot launch scans through
  it yet.
- Docker or Podman, if you have them. Without either, the connector runs
  the toolbox itself, with a runtime it carries (crun, pinned and checked),
  which needs cgroup v2 and overlayfs, as current distributions have.
- `iproute2`, `nftables` and `util-linux`, which most distributions ship.
- Root, because it creates the toolbox's network and fences it.
- Outbound HTTPS to HKr, and nothing else: the toolbox image comes through
  the same connection. `HTTPS_PROXY` is honoured.
- About 20 GiB of free disk for the toolbox image. Up to 8 GiB of that is a
  cache that makes updates smaller (`hkr-connector run --image-cache-gb N` to
  change it); the connector gives it up if the disk fills. The toolbox may
  write up to 20 GiB more (`--toolbox-disk-gb`) before it is stopped.

The toolbox may use up to 75% of the machine's memory
(`--toolbox-memory-gb`) and run up to 4096 processes (`--toolbox-pids`).
Add these flags to `HKR_CONNECTOR_FLAGS` (see *Raspberry Pi* below).

## Install

### Debian, Ubuntu

```sh
curl -fsSL https://packages.chrom.ar/chroma.gpg | sudo tee /usr/share/keyrings/chroma.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/chroma.gpg] https://packages.chrom.ar/apt stable main" | sudo tee /etc/apt/sources.list.d/chroma.list
sudo apt update && sudo apt install hkr-connector
```

### Fedora, RHEL

```sh
sudo curl -fsSLo /etc/yum.repos.d/chroma.repo https://packages.chrom.ar/rpm/chroma.repo
sudo dnf install hkr-connector
```

The packages install `hkr-connector` and a systemd unit, `hkr-connector`,
which enrolling starts (see *Use*).

### Raspberry Pi

Use a 64-bit Raspberry Pi OS and the Debian steps above. Connect it by
Ethernet: the toolbox has a hardware address of its own, which most Wi-Fi
access points refuse. If Wi-Fi is on too, test the wired network only, by
putting this in `/etc/default/hkr-connector`:

```sh
HKR_CONNECTOR_FLAGS="--interface eth0"
```

### macOS

The connector needs a Linux kernel, so on a Mac it runs in a small
[Lima](https://lima-vm.io) VM with its own address on your network. Connect
the Mac by Ethernet, for the same reason as above.

1. Install Lima (`brew install lima`), then `socket_vmnet` and its sudoers
   file, as [Lima's guide](https://lima-vm.io/docs/config/network/managed/macos/)
   says.
2. In `~/.lima/_config/networks.yaml`, set the `bridged` network's
   `interface` to your Ethernet port (`networksetup -listallhardwareports`
   names it).
3. Create the VM, which installs the connector, and open a shell in it for
   the steps under *Use*:

   ```sh
   limactl start --name hkr https://raw.githubusercontent.com/chrom-ar/hkr-connector/master/packaging/lima.yaml
   limactl shell hkr
   ```

   In the VM, enroll starts it as a service. Never run it in the
   foreground: the service tests only the LAN, while `hkr-connector run`
   alone would also take Lima's own network, which leads to your Mac.

### Any other Linux

Download `hkr-connector_linux_amd64.tar.gz` (or `_arm64`) and
`checksums.txt` from the [latest
release](https://github.com/chrom-ar/hkr-connector/releases/latest), check
them as below, and install it owned by root:

```sh
sudo install -o root -g root -m 0755 hkr-connector /usr/local/bin/
```

### Check what you run

Every release is built by GitHub Actions from its tag, and signed there.
Before you run it:

1. **The checksums:** `sha256sum --ignore-missing -c checksums.txt`.
2. **The signature:** with the [GitHub CLI](https://cli.github.com),

   ```sh
   gh attestation verify hkr-connector_linux_amd64.tar.gz --repo chrom-ar/hkr-connector
   ```

   This proves the file was built by this repository's release workflow,
   from the tag it names.
3. **The source, if you want to go further:** builds are reproducible.
   With Go at the version in `go.mod`:

   ```sh
   git clone https://github.com/chrom-ar/hkr-connector && cd hkr-connector
   git checkout v1.2.3
   make reproduce V=1.2.3
   ```

   It prints the SHA-256 of the binaries it built. They match the ones in
   the release's tarballs, byte for byte.

### Upgrade

With the packages, `sudo apt upgrade` or `sudo dnf upgrade`, then
`sudo systemctl restart hkr-connector`. Otherwise, replace the binary with
a newer checked release. HKr shows each connector's version, and the
connector keeps its identity across upgrades. A restart removes a running
toolbox, and HKr resumes its test in a new one.

## Use

1. **Add the network in HKr**, under *Domains → Test an internal network
   instead*. Name it, give its internal domain (say `corp.internal`), and
   list anything to leave out.
2. **Create the enrollment command** on the network's page: it gives you
   a command to run on the machine and a token to paste when it asks:

   ```sh
   sudo hkr-connector enroll --url https://app.hkr.chrom.ar
   ```

   The token is shown once, works for an hour, and enrolls one machine. It can also be piped in
   (`… | sudo hkr-connector enroll --url …`); `--token` works too, but puts
   it where other users of the machine can see it while it runs. The connector trusts only
   HKr's own key, which each release carries, so a proxy in the way cannot
   pass for HKr. To enroll with another HKr server, add
   `--hkr-key-sha256` and that server's key fingerprint, checked with its
   operators.
3. **It starts by itself.** Installed from a package, enroll starts the
   `hkr-connector` service, and it shows up in HKr as connected within a
   minute. Otherwise enroll says what to run, `sudo hkr-connector run`.
   Add `--no-start` to enroll only.

   It reports to HKr what it can reach: every private segment this machine
   is on, minus what you left out. HKr shows that as the record of what you
   authorized. Launch scans from HKr.

| Command | What it does |
|---|---|
| `hkr-connector status` | Shows which network it serves and the HKr key it trusts |
| `hkr-connector version` | Prints its version |

**Revoking** it (the Revoke button on the network's page) stops it at once
and ends any scan running on that network. It removes its toolbox and exits
with status 3, and systemd leaves it stopped. The connector removes its
toolbox whenever it stops, and also when it has not reached HKr for
15 minutes, since a revocation or a new exclusion could not reach it then.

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
make check   # gofmt, tidy, vet, staticcheck, golangci-lint, tests, govulncheck, cross-builds
docker run --rm --privileged -v "$PWD":/src -w /src golang:1.27 make netns-deps netns
             # the boundary itself, as root in Linux
make deps    # dependencies with newer versions; make update takes them
make release # tags the next version from CHANGELOG.md's Unreleased section; CI publishes
```
