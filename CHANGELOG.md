# Changelog

## Unreleased

- First release. The connector lets HKr test a network from the inside over
  one outbound connection, inside a boundary it enforces and reports:
  every private segment the machine is on, minus what you excluded.
- Every frame between the connector and HKr is authenticated.
- Excluded hosts are refused by hardware address too, and edits to the
  exclusions in HKr reach a running connector.
- Damage control paces or halts a host that degrades under the test.
- HKr shows the toolbox's ARP and other link-layer activity.
- Signed, reproducible releases, also as .deb and .rpm packages.
