.PHONY: lint test vg-qualify clean

lint:
	CARGO_BUILD_WARNINGS=deny cargo check --workspace --all-targets

test:
	cargo test --workspace

vg-qualify:
	admin/vg-qualify

clean:
	cargo clean
