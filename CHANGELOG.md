# Changelog

## Unreleased

- Built with Go 1.27.5 and newer libraries, which fix security flaws in Go's
  standard library. We found no way to use them against a connector.

## 0.1.2

- `enroll` starts the connector: with the package's systemd unit it
  enables and restarts the service; otherwise it says to run
  `sudo hkr-connector run`. `--no-start` enrolls only.

## 0.1.1

- A revoked or superseded connector's service reads as stopped, not failed.
- Purging the .deb, or erasing the .rpm, deletes /var/lib/hkr-connector:
  the enrollment, its private key and the cached images. Removing the
  package no longer leaves its service listed as failed.
- `cleanup` of a container the connector does not have answers that it is
  gone, as `alive` does, rather than an error.

## 0.1.0

- First release. The connector lets HKr test a network from the inside over
  one outbound connection, inside a boundary it enforces and reports:
  every private segment the machine is on, minus what you excluded.
- Every frame between the connector and HKr is encrypted and authenticated
  (AES-256-GCM), under keys agreed with X25519 and ML-KEM-768, so a proxy in
  between can neither read nor alter anything.
- The connector and HKr prove their identities with post-quantum signatures
  (ML-DSA-65) as well as classical ones. Each release carries HKr's key and
  trusts no other, unless you name one with `enroll --hkr-key-sha256`.
- `enroll` asks for the token, or reads it from stdin, so it never shows in
  the process list.
- Excluded hosts are refused by hardware address too, and edits to the
  exclusions in HKr reach a running connector.
- Damage control paces or halts a host that degrades under the test, over
  TCP, UDP and ICMP, IPv4 and IPv6.
- The toolbox cannot pass for a host out of scope: it sends only from
  in-scope addresses, and cannot claim an excluded device, the gateway or
  the connector's host, nor act as a router or DHCP server.
- The toolbox is held to limits: 75% of the machine's memory, 4096
  processes and 20 GiB of disk by default, each set with a flag on `run`.
- If HKr is unreachable for 15 minutes, the connector removes the toolbox:
  a revocation or a new exclusion could not reach it. Calls the toolbox
  makes during a shorter outage wait for HKr to come back.
- The connector loads only HKr's own toolbox image, under a name of its
  own, and acts only on the containers it started.
- HKr shows the toolbox's ARP and other link-layer activity.
- The connector needs one outbound connection and nothing else: HKr relays
  the toolbox image down it, checked blob by blob, and the run's archive
  goes up it to HKr, never straight to S3.
- Docker or Podman are no longer required: without them, the connector
  runs the toolbox with a runtime of its own, as isolated as with Docker.
- Signed, reproducible releases, also as .deb and .rpm packages. Removing
  a package stops the service.
- `run --interface` tests only the networks on the interfaces you name.
- Runs on Macs, in a Lima VM.
