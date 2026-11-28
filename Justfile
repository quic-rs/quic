set shell := ["bash", "-euo", "pipefail", "-c"]

raw_cargo := shell('if [ -x "${HOME:-}/.cargo/bin/cargo" ]; then printf "%s" "$HOME/.cargo/bin/cargo"; else command -v cargo; fi')

# Format check
fmt:
    cargo fmt --all --check

# Clippy lint (all targets, all features, warnings as errors)
lint:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Run test suite with nextest
test:
    cargo nextest run --workspace --all-features --no-fail-fast

# Run doc tests across production crates
doctest:
    {{raw_cargo}} test --workspace --exclude quon-interop --all-features --doc

# Strict bare-metal no_std verification (ARM Cortex-M4F, zero alloc)
no-std-check:
    {{raw_cargo}} check -p quon-buf -p quon-crypto -p quon-lb -p quon-core -p quon --target thumbv7em-none-eabihf --no-default-features

# WebAssembly target verification (no_std core + no_std/alloc H3/WebTransport/MASQUE)
wasm-check:
    {{raw_cargo}} check -p quon-buf -p quon-crypto -p quon-lb -p quon-core -p quon -p quon-h3 -p quon-wt -p quon-masque --target wasm32-unknown-unknown --no-default-features

# Feature powerset check
features:
    {{raw_cargo}} hack check --workspace --feature-powerset --depth 1

# Documentation check (warnings as errors)
doc:
    RUSTDOCFLAGS="-D warnings" {{raw_cargo}} doc --workspace --all-features --no-deps

# Verify zero C/BoringSSL/OpenSSL/aws-lc/ring dependencies across production crates
pure-rust-check:
    ! {{raw_cargo}} tree --workspace --exclude quon-interop --all-features | command grep -E '(^|[[:space:]])(boring|openssl|aws-lc|ring|cc|cmake) v'

# Windows IOCP / fallback data-plane clippy check
windows-check:
    {{raw_cargo}} clippy --workspace --target x86_64-pc-windows-msvc -- -D warnings

# Minimum Supported Rust Version check
msrv:
    {{raw_cargo}} +1.89.0 check --workspace --all-targets --all-features

# Miri Stacked Borrows & Tree Borrows checks on SlabPool and UringDriver slot states
miri:
    {{raw_cargo}} +nightly miri test -p quon-buf --all-features
    MIRIFLAGS="-Zmiri-tree-borrows" {{raw_cargo}} +nightly miri test -p quon-buf --all-features
    {{raw_cargo}} +nightly miri test -p quon-uring --lib -- --skip linux_sk_reuseport_ebpf
    MIRIFLAGS="-Zmiri-tree-borrows" {{raw_cargo}} +nightly miri test -p quon-uring --lib -- --skip linux_sk_reuseport_ebpf

# Live privileged Linux kernel eBPF (SO_ATTACH_REUSEPORT_EBPF) and SO_TXTIME (fq qdisc) tests
ci-privileged:
    for target in "--lib" "--test kernel_ebpf_reuseport" "--test kernel_so_txtime" "--test localhost_uring"; do \
        bin=$({{raw_cargo}} test -p quon-uring $target --no-run --message-format=json \
            | jq -r 'select(.executable != null) | .executable' | tail -n 1); \
        echo "=== sudo -n $target ($bin) ==="; \
        sudo -n "$bin" --nocapture; \
    done

# Check cargo-fuzz harnesses compile cleanly
fuzz-check:
    {{raw_cargo}} check --manifest-path fuzz/Cargo.toml

# Run localhost + lossy-link BBRv3 benchmark against quinn-proto
bench:
    {{raw_cargo}} run --release -p quon-interop --example bench_vs_quinn

# Full local CI parity gate
ci: fmt lint test doctest no-std-check wasm-check features doc pure-rust-check fuzz-check
