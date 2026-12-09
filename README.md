# guix-rs-demo

A Rust library + CLI demonstrating the internals of the [GNU Guix](https://guix.gnu.org) store:

- **store paths** — Nix/Guix base32 encoding, store-path hashing, fingerprint formats
- **derivations** — parse/serialize `.drv` ATerms (phase 2)
- **build DAG** — derivation graph, topological build order (phase 3)
- **demo CLI** — `parse` / `path` / `plan` commands over real `.drv` files (phase 4)

Zero external dependencies: everything is `std`-only, which also keeps the closure
tiny for deterministic Guix packaging (see `guix.scm`, phase 5).

## Layout

```
src/
  lib.rs        crate root
  base32.rs     Nix base32 codec (charset 0-9a-df-np-sv-z)
  hash.rs       SHA-256 (std-only implementation)
  store_path.rs store path types + fingerprint hashing
  main.rs       demo CLI
github        CI workflow — rename to .github/workflows/ci.yml
```

## Usage

```console
$ guix-rs hash README.md        # sha256 of a file (hex)
```

## CI

`github` at the repo root is the GitHub Actions workflow; move it to
`.github/workflows/ci.yml` to activate (fmt, clippy, tests).

## License

MIT OR Apache-2.0
