# Reproducing the checks

Start in the extracted crate or checkout. The recorded host used Rust 1.97.1 on Linux x86-64. Install rustfmt, Clippy and cargo-deny 0.22.3 for the additional checks. Initial dependency resolution and advisory refresh require network access.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --release
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo run --locked --example raw
cargo run --locked --example release
cargo deny --locked check
cargo bench --locked --bench verify > timings.csv
# Optional on Linux when CPU 2 is available
taskset -c 2 cargo bench --locked --bench verify > replicate.csv
```

For coverage, install llvm-tools-preview for the same toolchain. Run in Bash from a clean build directory.

```bash
tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
work=$(mktemp -d)
export CARGO_TARGET_DIR="$work/build" LLVM_PROFILE_FILE="$work/%m-%p.profraw"
RUSTFLAGS="-C instrument-coverage" cargo test --locked --test verification
"$tools/llvm-profdata" merge -sparse "$work"/*.profraw -o "$work/merged"
exe=$(find "$work/build/debug/deps" -type f -executable -name 'verification-*' | head -1)
"$tools/llvm-cov" report "$exe" -instr-profile="$work/merged" "$PWD/src/lib.rs"
```

Use the [NIST extraction notes](tests/nist/NOTICE.md) and [JavaScript generation instructions](tests/interop/README.md) to check provenance. Fresh randomized signatures can differ. Compare expected decisions and error categories before updating fixtures. Run both examples from the unpacked archive as a packaging check.

## Inspect individual decisions

Run `cargo test --locked --release --test verification -- --nocapture --test-threads=1` to print each fixture ID, expected result, observed result and elapsed nanoseconds. The NIST timer covers hex decoding of the input fields, key import and verification. The dual policy timer covers policy construction and verification after decoding the payload and signatures. The harness checks typed results independently of the printed output. Use the benchmark for comparative timing.
