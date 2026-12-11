BINARY_NAME := kube-quarantine
KIND_CLUSTER := kq-dev

.PHONY: build release test test-e2e lint fmt fmt-check audit deny kind-up kind-down clean

build:
	cargo build

release:
	cargo build --release

test:
	cargo test --lib --bins --tests -- --skip e2e_

test-e2e:
	cargo test --test e2e_kind_test -- --nocapture

lint:
	cargo clippy --all-targets --all-features -- -D warnings

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

audit:
	cargo audit

deny:
	cargo deny check

kind-up:
	kind get clusters | grep -q "^$(KIND_CLUSTER)$$" || kind create cluster --name $(KIND_CLUSTER)

kind-down:
	kind delete cluster --name $(KIND_CLUSTER)

clean:
	cargo clean

docker-build:
	docker build -t kube-quarantine:local .

docker-scan: docker-build
	trivy image --severity HIGH,CRITICAL --exit-code 1 --ignore-unfixed kube-quarantine:local
