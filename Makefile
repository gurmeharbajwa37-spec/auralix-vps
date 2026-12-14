.PHONY: build release test lint fmt run clean audit

build:
	cargo build --locked

release:
	cargo build --release --locked

test:
	cargo test --locked --all-features

lint:
	cargo fmt --check && cargo clippy --locked --all-targets --all-features -- -D warnings

fmt:
	cargo fmt

run:
	cargo run --locked

audit:
	-@cargo audit || echo "cargo audit not installed"
	-@cargo deny check || echo "cargo deny not installed"

clean:
	cargo clean
