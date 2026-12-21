.PHONY: lint test vg-qualify clean

lint:
	cargo clippy --workspace --all-targets -- --deny warnings

test:
	cargo test --workspace

vg-qualify:
	admin/vg-qualify

clean:
	cargo clean
