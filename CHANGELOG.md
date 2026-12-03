# Changelog

## Unreleased

- First release. The connector lets HKr test a network from the inside over
  one outbound connection, inside a boundary it enforces and reports:
  every private segment the machine is on, minus what you excluded.
- Every frame between the connector and HKr is authenticated.
- The connector and HKr prove their identities with post-quantum signatures
  as well as classical ones.
- Excluded hosts are refused by hardware address too, and edits to the
  exclusions in HKr reach a running connector.
- Damage control paces or halts a host that degrades under the test.
- HKr shows the toolbox's ARP and other link-layer activity.
- The connector needs one outbound connection and nothing else: HKr relays
  the toolbox image down it, checked blob by blob, and the run's archive
  goes up it to HKr, never straight to S3.
- Docker or Podman are no longer required: without them, the connector
  runs the toolbox with a runtime of its own, as isolated as with Docker.
- Signed, reproducible releases, also as .deb and .rpm packages.
- `run --interface` tests only the networks on the interfaces you name.
- Runs on Macs, in a Lima VM.
