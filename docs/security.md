# Security

The connector runs inside your network and drives a toolbox that can attack
it. This page says what it may do, what it may not, and what leaves your
network. The code here is all there is, so you can check every line of it.

## What it can reach

- Every private network the machine is on, unless you name the interfaces
  to use (`run --interface`). HKr shows the list before any test. Shared
  carrier-grade NAT space (100.64.0.0/10) counts only on an interface you
  name. During a test the list can only shrink, whatever addresses the
  machine is given meanwhile.
- Never what you excluded, and never the internet.
- The toolbox is fenced by firewall rules in its own network namespace,
  which it has no permission to change. Whatever they refuse is reported to
  HKr.

**To keep a device out completely**, exclude it by its own address rather
than inside a large range, or keep it on another network. The connector can
then refuse it by hardware address too.

## What it does to your hosts

It tests as an attacker inside your network would, short of causing damage.
It watches the hosts under test, slows down on one that struggles, and stops
on one that stops answering. Hosts tested only over UDP or IPv6 may not be
watched, so exclude anything that must not be disturbed.

## The connection to HKr

- One outbound HTTPS connection; no inbound port is opened.
- Each side proves its identity with a key the other learned when you
  enrolled the connector, and every message is encrypted and
  authenticated, so a proxy in between can neither read nor alter
  anything.
- Revoking the connector in HKr stops it at once. If the connector cannot
  reach HKr for 15 minutes, it stops the test on its own.

## What leaves your network

- Findings, evidence, notes and the test's archive, which go to HKr.
- The toolbox's model calls, which HKr makes with its own keys.
- A record of what the fence refused, and of the devices it saw while
  enforcing your exclusions.

## On the machine

- It runs as root, because it creates the toolbox's network and fences it.
  Its key and settings are in `/var/lib/hkr-connector`, readable only by
  root.
- It uses Docker or Podman when you have them, and only touches containers
  it created. Otherwise it runs the toolbox itself. If you rely on AppArmor
  or SELinux, install Docker or Podman, so that their profiles apply to the
  toolbox.

## Releases

Releases are built from this repository by GitHub Actions, with a signed
record of where they came from, and anyone can rebuild them byte for byte.
The README says how to check yours.
