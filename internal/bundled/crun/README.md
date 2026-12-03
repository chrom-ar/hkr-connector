# crun

The bundled runtime's OCI runtime: [crun](https://github.com/containers/crun),
a static build from its GitHub release. `crun.lock` pins the version and
the SHA-256 of each architecture's binary.

`make crun` downloads each binary into its architecture's directory (`amd64/crun`, `arm64/crun`),
and refuses any whose hash differs from the lock. They are not kept in git;
every build, release builds included, fetches and checks them.

To update: change `crun.lock` to the new release's version and hashes,
then run `make crun`.
