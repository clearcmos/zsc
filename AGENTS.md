# zsc

Read `CLAUDE.md` first: it covers the architecture, file format, crypto choices and conventions.

## Code Review Rules

### Existing archives must keep opening

- Treat anything that could stop existing `.zsc` files from opening as P1: Argon2id output, XChaCha20-Poly1305 behavior, chunk nonces, or the header bytes.
- Treat any change to or removal of a file in `tests/fixtures/`, or of the expected values in `output_matches_first_v2_build`, as P1. Adding a fixture is fine.

### Dependency bumps

- For a major bump, or a minor one below 1.0, read the release notes of every version in between and check each place `src/` uses the package.
