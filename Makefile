.PHONY: all build build-helper build-frontend build-tauri dev clean setup-capabilities

all: build

build-helper:
	cargo build --release -p ebpf-helper
	@echo "eBPF Helper built"

build-frontend:
	npm install
	npm run build

build-tauri: build-frontend
	cargo build --release -p security-monitor-tauri

build: build-helper build-tauri
	@echo "Full build completed"

dev:
	npm run tauri dev

setup-capabilities: build-helper
	sudo ./scripts/set_capabilities.sh
	@echo "Capabilities set for eBPF Helper"

run-with-helper: build
	./scripts/start_helper.sh &
	sleep 1
	npm run tauri dev

clean:
	cargo clean
	rm -rf dist
	rm -rf node_modules
	rm -f /tmp/ebpf-helper.sock
