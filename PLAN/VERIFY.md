# Verification

Looper runs these from the repo root each iteration.

```bash
cargo build
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```
