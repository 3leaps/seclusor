# seclusor Makefile
# Git-trackable secrets management library (Rust + Go/TypeScript bindings)
#
# Quick Reference:
#   make help       - Show all available targets
#   make bootstrap  - Install tools (sfetch -> goneat)
#   make check      - Run all quality checks (fmt, lint, test, deny)
#   make fmt        - Format code (cargo fmt + goneat format)
#   make build      - Build all crates

.PHONY: all help bootstrap bootstrap-prereqs bootstrap-release-tools bootstrap-format-tools bootstrap-rust-tools bootstrap-force tools check check-all test fmt fmt-check shfmt-run shfmt-version-guard lint license-check build build-release clean
.PHONY: ffi-header build-ffi go-bindings-sync go-bindings-ci go-bindings-fetch go-build go-test go-test-committed ts-build ts-test embed-verify
.PHONY: precommit prepush pr-final repo-status deny deny-all audit ci-security check-locked-builds check-child-env check-age-boundary check-workflow-pins workflow-pins-sync negative-control-locks parity-check parity-manifest-regen negative-control-parity miri msrv
.PHONY: check-windows check-windows-msvc check-windows-gnu
.PHONY: install dogfood-cli
.PHONY: version version-patch version-minor version-major version-set version-sync version-check
.PHONY: ci release-check release-preflight embedded-docs-sync negative-control-embedded-docs
.PHONY: release-clean release-download release-checksums release-sign release-export-keys release-stage-anchors release-insert-anchors
.PHONY: release-verify release-verify-checksums release-verify-signatures release-verify-keys
.PHONY: release-notes release-create-draft release-upload release-upload-all release release-tag release-verify-tag release-push-tag release-verify-remote-tag release-guard-signing-env test-release-controls
.PHONY: update-homebrew-formula update-scoop-manifest

# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------

VERSION := $(shell cargo metadata --format-version 1 --no-deps 2>/dev/null | \
	grep -o '"version":"[^"]*"' | head -1 | cut -d'"' -f4 || echo "dev")

BIN_DIR := $(CURDIR)/bin

SFETCH_VERSION ?= v0.4.11
GONEAT_VERSION ?= v0.6.0
PRETTIER_VERSION ?= 3.8.3
BIOME_VERSION ?= 2.4.15
YAMLFMT_VERSION ?= v0.21.0
# Match the shfmt in the CI runner image; releases format some constructs differently.
SHFMT_VERSION ?= v3.13.1
TOOL_PATH := $(BIN_DIR):$(BIN_DIR)/node/bin:$(PATH)

SFETCH = $(shell [ -x "$(BIN_DIR)/sfetch" ] && echo "$(BIN_DIR)/sfetch" || command -v sfetch 2>/dev/null)
GONEAT = $(shell [ -x "$(BIN_DIR)/goneat" ] && echo "$(BIN_DIR)/goneat" || command -v goneat 2>/dev/null)

CARGO = cargo
GO_BINDINGS_DIR := bindings/go/seclusor
TS_BINDINGS_DIR := bindings/typescript
GO_OS := $(shell go env GOOS 2>/dev/null || echo "unknown")
GO_ARCH := $(shell go env GOARCH 2>/dev/null || echo "unknown")
GO_PLATFORM := $(GO_OS)-$(GO_ARCH)

HOMEBREW_TAP_DIR ?= ../homebrew-tap
HOMEBREW_TAP_REPO ?= https://github.com/3leaps/homebrew-tap.git
SCOOP_BUCKET_DIR ?= ../scoop-bucket
SCOOP_BUCKET_REPO ?= https://github.com/3leaps/scoop-bucket.git

# -----------------------------------------------------------------------------
# Default and Help
# -----------------------------------------------------------------------------

all: check

help: ## Show available targets
	@echo "seclusor - Git-Trackable Secrets Management"
	@echo "Age-encrypted secrets with library-first design."
	@echo ""
	@echo "Development:"
	@echo "  help            Show this help message"
	@echo "  bootstrap       Install tools (sfetch -> goneat)"
	@echo "  build           Build all crates (debug)"
	@echo "  build-release   Build all crates (release)"
	@echo "  install         Install seclusor binary to ~/.local/bin"
	@echo "  ffi-header      Generate C header for seclusor-ffi"
	@echo "  build-ffi       Build seclusor-ffi static and shared libraries"
	@echo "  go-bindings-sync  Sync generated header + static lib into Go bindings"
	@echo "  go-bindings-ci    Dispatch Go bindings prep workflow for current VERSION"
	@echo "  go-bindings-fetch Download + verify Go bindings CI bundle into working tree"
	@echo "  go-build        Build Go bindings module"
	@echo "  go-test         Run Go bindings tests"
	@echo "  go-test-committed  Run Go bindings tests against committed prebuilt lib"
	@echo "  ts-build        Build TypeScript N-API bindings"
	@echo "  ts-test         Run TypeScript bindings tests"
	@echo "  embed-verify    Verify docs embed manifest/build pipeline"
	@echo "  dogfood-cli     Run end-to-end CLI dogfooding matrix"
	@echo "  clean           Remove build artifacts"
	@echo ""
	@echo "Quality gates:"
	@echo "  check           Run all quality checks (fmt, lint, test, deny)"
	@echo "  ci              Run exactly what CI runs (fmt, clippy, test, deny, version-check)"
	@echo "  test            Run test suite"
	@echo "  fmt             Format code (cargo fmt + goneat format)"
	@echo "  lint            Run linting (cargo clippy + goneat lint)"
	@echo "  precommit       Pre-commit checks (fast: fmt, clippy)"
	@echo "  prepush         Pre-push checks (thorough: fmt, clippy, test, deny, version-check)"
	@echo "  pr-final        Final local PR gate before pushing a branch"
	@echo "  msrv            Verify build+test on MSRV toolchain"
	@echo "  miri            Run Miri UB detection on FFI crate (nightly)"
	@echo "  deny            Run cargo-deny license checks (offline-safe)"
	@echo "  deny-all        Run full cargo-deny checks (includes advisories)"
	@echo "  audit           Run cargo-audit security scan"
	@echo "  check-workflow-pins Verify workflow SHA-256 pins and read-only policy"
	@echo "  check-windows   Run Windows target cargo checks (no link)"
	@echo ""
	@echo "Release:"
	@echo "  release-preflight  Verify all pre-tag requirements (REQUIRED before tagging)"
	@echo "  release-insert-anchors  Generate public-key fingerprint anchors (maintainer only)"
	@echo "  release-tag       Create both signed release tags locally (maintainer only)"
	@echo "  release-verify-tag Verify both local signed tags"
	@echo "  release-push-tag  Push both signed tags after the cue (maintainer only)"
	@echo "  release-verify-remote-tag  Check both GitHub Verified tags"
	@echo "  release-check      Version consistency + package check"
	@echo "  embedded-docs-sync Refresh the packaged embedded-doc snapshot"
	@echo "  negative-control-embedded-docs Prove embedded-doc fail-closed checks"
	@echo "  release-clean      Remove dist/release contents and anchor state"
	@echo "  release-download   Download + verify CI release bundle from GitHub Actions"
	@echo "  release-checksums  Generate SHA256SUMS and SHA512SUMS"
	@echo "  release-sign       Sign checksum manifests (minisign + PGP)"
	@echo "  release-export-keys Export public signing keys"
	@echo "  release-verify     Verify checksums, signatures, and keys"
	@echo "  release-notes      Extract release notes to dist"
	@echo "  release-create-draft Create verified draft release on GitHub"
	@echo "  release-upload     Upload provenance to an existing draft release"
	@echo "  release-upload-all Upload all assets to an existing draft release"
	@echo "  release            Full local signing + draft creation workflow"
	@echo "  update-homebrew-formula  Update homebrew-tap formula (requires sibling)"
	@echo "  update-scoop-manifest   Update scoop-bucket manifest (requires sibling)"
	@echo ""
	@echo "Version management:"
	@echo "  version         Print current version"
	@echo "  version-check   Validate version consistency across files"
	@echo "  version-patch   Bump patch version (0.1.0 -> 0.1.1)"
	@echo "  version-minor   Bump minor version (0.1.0 -> 0.2.0)"
	@echo "  version-major   Bump major version (0.1.0 -> 1.0.0)"
	@echo "  version-set     Set explicit version (V=X.Y.Z)"
	@echo "  version-sync    Sync VERSION to Cargo.toml and package.json"
	@echo ""
	@echo "Current version: $(VERSION)"

# -----------------------------------------------------------------------------
# Bootstrap
# -----------------------------------------------------------------------------

bootstrap: ## Install required tools (sfetch -> goneat)
	@echo "Bootstrapping seclusor development environment..."
	@echo ""
	@$(MAKE) bootstrap-prereqs
	@$(MAKE) bootstrap-release-tools
	@$(MAKE) bootstrap-format-tools
	@$(MAKE) bootstrap-rust-tools
	@echo ""
	@echo "[ok] Bootstrap complete"

bootstrap-prereqs:
	@if ! command -v curl >/dev/null 2>&1; then \
		echo "[!!] curl not found (required for bootstrap)"; \
		exit 1; \
	fi
	@echo "[ok] curl found"
	@if ! command -v cargo >/dev/null 2>&1; then \
		echo "[!!] cargo not found (required)"; \
		echo ""; \
		echo "Install Rust toolchain:"; \
		echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"; \
		exit 1; \
	fi
	@echo "[ok] cargo: $$(cargo --version)"
	@if ! command -v go >/dev/null 2>&1; then \
		echo "[!!] go not found (required for yamlfmt/gofmt)"; \
		exit 1; \
	fi
	@echo "[ok] go: $$(go version)"
	@if ! command -v npm >/dev/null 2>&1; then \
		echo "[!!] npm not found (required for pinned prettier/biome)"; \
		exit 1; \
	fi
	@echo "[ok] npm: $$(npm --version)"
	@echo ""

bootstrap-release-tools:
	@mkdir -p "$(BIN_DIR)"
	@if [ "$(FORCE)" = "1" ] || { [ ! -x "$(BIN_DIR)/sfetch" ] && ! command -v sfetch >/dev/null 2>&1; }; then \
		echo "[..] Installing sfetch $(SFETCH_VERSION) repo-local..."; \
		tmp_dir="$$(mktemp -d)"; \
		trap 'rm -rf "$$tmp_dir"' EXIT; \
		case "$$(uname -s)-$$(uname -m)" in \
			Darwin-arm64|Darwin-aarch64) asset="sfetch_darwin_arm64.tar.gz" ;; \
			Linux-x86_64|Linux-amd64) asset="sfetch_linux_amd64.tar.gz" ;; \
			Linux-aarch64|Linux-arm64) asset="sfetch_linux_arm64.tar.gz" ;; \
			*) echo "[!!] Unsupported sfetch platform: $$(uname -s)-$$(uname -m)"; exit 1 ;; \
		esac; \
		base_url="https://github.com/3leaps/sfetch/releases/download/$(SFETCH_VERSION)"; \
		curl -fsSL "$$base_url/$$asset" -o "$$tmp_dir/$$asset" || exit 1; \
		curl -fsSL "$$base_url/SHA256SUMS" -o "$$tmp_dir/SHA256SUMS" || exit 1; \
		cd "$$tmp_dir" && grep "  $$asset$$" SHA256SUMS > "$$asset.sha256" || exit 1; \
		if command -v sha256sum >/dev/null 2>&1; then \
			cd "$$tmp_dir" && sha256sum -c "$$asset.sha256" || exit 1; \
		else \
			cd "$$tmp_dir" && shasum -a 256 -c "$$asset.sha256" || exit 1; \
		fi; \
		tar -xzf "$$tmp_dir/$$asset" -C "$$tmp_dir" || exit 1; \
		install -m 0755 "$$tmp_dir/sfetch" "$(BIN_DIR)/sfetch" || exit 1; \
	else \
		echo "[ok] sfetch already installed"; \
	fi
	@SFETCH_BIN=""; \
	if [ -x "$(BIN_DIR)/sfetch" ]; then SFETCH_BIN="$(BIN_DIR)/sfetch"; \
	elif command -v sfetch >/dev/null 2>&1; then SFETCH_BIN="$$(command -v sfetch)"; fi; \
	if [ -z "$$SFETCH_BIN" ]; then echo "[!!] sfetch installation failed"; exit 1; fi; \
	echo "[ok] sfetch: $$SFETCH_BIN"
	@echo ""
	@SFETCH_BIN=""; \
	if [ -x "$(BIN_DIR)/sfetch" ]; then SFETCH_BIN="$(BIN_DIR)/sfetch"; \
	elif command -v sfetch >/dev/null 2>&1; then SFETCH_BIN="$$(command -v sfetch)"; fi; \
	if [ "$(FORCE)" = "1" ] || { [ ! -x "$(BIN_DIR)/goneat" ] && ! command -v goneat >/dev/null 2>&1; }; then \
		echo "[..] Installing goneat $(GONEAT_VERSION) via sfetch (repo-local)..."; \
		$$SFETCH_BIN --repo fulmenhq/goneat --tag $(GONEAT_VERSION) --dest-dir "$(BIN_DIR)"; \
	else \
		echo "[ok] goneat already installed"; \
	fi
	@if [ -x "$(BIN_DIR)/goneat" ]; then \
		echo "[ok] goneat: $$("$(BIN_DIR)/goneat" version 2>&1 | head -n1)"; \
	elif command -v goneat >/dev/null 2>&1; then \
		echo "[ok] goneat: $$(goneat version 2>&1 | head -n1)"; \
	else \
		echo "[!!] goneat installation failed"; exit 1; \
	fi
	@echo ""

bootstrap-format-tools:
	@echo "[..] Checking Goneat formatter dependencies..."
	@if [ "$(FORCE)" = "1" ] || [ ! -x "$(BIN_DIR)/yamlfmt" ]; then \
		echo "[..] Installing yamlfmt $(YAMLFMT_VERSION) repo-local..."; \
		GOBIN="$(BIN_DIR)" go install github.com/google/yamlfmt/cmd/yamlfmt@$(YAMLFMT_VERSION); \
	else \
		echo "[ok] yamlfmt installed"; \
	fi
	@if [ "$(FORCE)" = "1" ] || [ "$$("$(BIN_DIR)/shfmt" --version 2>/dev/null)" != "$(SHFMT_VERSION)" ]; then \
		echo "[..] Installing shfmt $(SHFMT_VERSION) repo-local..."; \
		GOBIN="$(BIN_DIR)" go install mvdan.cc/sh/v3/cmd/shfmt@$(SHFMT_VERSION); \
	else \
		echo "[ok] shfmt installed"; \
	fi
	@if [ "$(FORCE)" = "1" ] || [ ! -x "$(BIN_DIR)/node/bin/prettier" ]; then \
		echo "[..] Installing prettier $(PRETTIER_VERSION) repo-local..."; \
		mkdir -p "$(BIN_DIR)/node"; \
		npm install --global --prefix "$(BIN_DIR)/node" prettier@$(PRETTIER_VERSION); \
	else \
		echo "[ok] prettier installed"; \
	fi
	@if [ "$(FORCE)" = "1" ] || [ ! -x "$(BIN_DIR)/node/bin/biome" ]; then \
		echo "[..] Installing biome $(BIOME_VERSION) repo-local..."; \
		mkdir -p "$(BIN_DIR)/node"; \
		npm install --global --prefix "$(BIN_DIR)/node" @biomejs/biome@$(BIOME_VERSION); \
	else \
		echo "[ok] biome installed"; \
	fi
	@PATH="$(TOOL_PATH)"; \
	if ! command -v yamlfmt >/dev/null 2>&1; then echo "[!!] yamlfmt installation failed"; exit 1; fi; \
	if ! command -v prettier >/dev/null 2>&1; then echo "[!!] prettier installation failed"; exit 1; fi; \
	if ! command -v biome >/dev/null 2>&1; then echo "[!!] biome installation failed"; exit 1; fi; \
	if [ "$$(shfmt --version 2>/dev/null)" != "$(SHFMT_VERSION)" ]; then echo "[!!] shfmt $(SHFMT_VERSION) installation failed"; exit 1; fi; \
	echo "[ok] yamlfmt: $$(yamlfmt -version 2>&1 | head -n1)"; \
	echo "[ok] shfmt: $$(shfmt --version)"; \
	echo "[ok] prettier: $$(prettier --version)"; \
	echo "[ok] biome: $$(biome --version 2>&1 | head -n1)"
	@echo ""

bootstrap-rust-tools:
	@echo "[..] Checking Rust dev tools..."
	@if ! command -v cargo-deny >/dev/null 2>&1; then \
		echo "[..] Installing cargo-deny..."; \
		cargo install cargo-deny --locked; \
	else \
		echo "[ok] cargo-deny installed"; \
	fi
	@if ! command -v cargo-audit >/dev/null 2>&1; then \
		echo "[..] Installing cargo-audit..."; \
		cargo install cargo-audit --locked; \
	else \
		echo "[ok] cargo-audit installed"; \
	fi
	@if ! command -v cbindgen >/dev/null 2>&1; then \
		echo "[..] Installing cbindgen..."; \
		cargo install cbindgen --locked; \
	else \
		echo "[ok] cbindgen installed"; \
	fi
	@if ! cargo set-version -V >/dev/null 2>&1; then \
		echo "[..] Installing cargo-edit..."; \
		cargo install cargo-edit --locked; \
	else \
		echo "[ok] cargo-edit installed"; \
	fi
	@if [ "$$(uname -s)" = "Darwin" ] && command -v rustup >/dev/null 2>&1; then \
		sysroot="$$(rustc --print sysroot 2>/dev/null || true)"; \
		host="$$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"; \
		if [ -n "$$sysroot" ] && [ -n "$$host" ] && [ ! -x "$$sysroot/lib/rustlib/$$host/bin/llvm-objcopy" ]; then \
			echo "[..] Installing rustup llvm-tools (for Go FFI archive bitcode stripping)..."; \
			rustup component add llvm-tools; \
		else \
			echo "[ok] rustup llvm-tools installed"; \
		fi; \
	fi

bootstrap-force: ## Force reinstall all tools
	@$(MAKE) bootstrap FORCE=1

tools: ## Verify external tools are available
	@echo "Verifying tools..."
	@if command -v cargo >/dev/null 2>&1; then \
		echo "[ok] cargo: $$(cargo --version)"; \
	else \
		echo "[!!] cargo not found (required - install rustup)"; \
	fi
	@if cargo fmt --version >/dev/null 2>&1; then \
		echo "[ok] rustfmt: $$(cargo fmt --version)"; \
	else \
		echo "[!!] rustfmt not found (rustup component add rustfmt)"; \
	fi
	@if cargo clippy --version >/dev/null 2>&1; then \
		echo "[ok] clippy: $$(cargo clippy --version)"; \
	else \
		echo "[!!] clippy not found (rustup component add clippy)"; \
	fi
	@if command -v cargo-deny >/dev/null 2>&1; then \
		echo "[ok] cargo-deny: $$(cargo-deny --version)"; \
	else \
		echo "[!!] cargo-deny not found (cargo install cargo-deny)"; \
	fi
	@if command -v cargo-audit >/dev/null 2>&1; then \
		echo "[ok] cargo-audit: $$(cargo-audit --version)"; \
	else \
		echo "[!!] cargo-audit not found (cargo install cargo-audit)"; \
	fi
	@if command -v cbindgen >/dev/null 2>&1; then \
		echo "[ok] cbindgen: $$(cbindgen --version)"; \
	else \
		echo "[!!] cbindgen not found (cargo install cbindgen)"; \
	fi
	@if cargo set-version -V >/dev/null 2>&1; then \
		echo "[ok] cargo-edit: $$(cargo set-version -V)"; \
	else \
		echo "[!!] cargo-edit not found (cargo install cargo-edit)"; \
	fi
	@PATH="$(TOOL_PATH)"; \
	if command -v yamlfmt >/dev/null 2>&1; then \
		echo "[ok] yamlfmt: $$(yamlfmt -version 2>&1 | head -n1)"; \
	else \
		echo "[!!] yamlfmt not found (run 'make bootstrap')"; \
	fi
	@PATH="$(TOOL_PATH)"; \
	if command -v prettier >/dev/null 2>&1; then \
		echo "[ok] prettier: $$(prettier --version)"; \
	else \
		echo "[!!] prettier not found (run 'make bootstrap')"; \
	fi
	@PATH="$(TOOL_PATH)"; \
	if command -v biome >/dev/null 2>&1; then \
		echo "[ok] biome: $$(biome --version 2>&1 | head -n1)"; \
	else \
		echo "[!!] biome not found (run 'make bootstrap')"; \
	fi
	@if [ -x "$(BIN_DIR)/sfetch" ]; then \
		echo "[ok] sfetch: $(BIN_DIR)/sfetch"; \
	elif command -v sfetch >/dev/null 2>&1; then \
		echo "[ok] sfetch: $$(command -v sfetch)"; \
	else \
		echo "[!!] sfetch not found (run 'make bootstrap')"; \
	fi
	@if [ -x "$(BIN_DIR)/goneat" ]; then \
		echo "[ok] goneat: $$("$(BIN_DIR)/goneat" version 2>&1 | head -n1)"; \
	elif command -v goneat >/dev/null 2>&1; then \
		echo "[ok] goneat: $$(goneat version 2>&1 | head -n1)"; \
	else \
		echo "[!!] goneat not found (run 'make bootstrap')"; \
	fi
	@echo ""

# -----------------------------------------------------------------------------
# Quality Gates
# -----------------------------------------------------------------------------

check: fmt-check lint test deny license-check check-child-env check-age-boundary check-workflow-pins ## Run all quality checks
	@echo "[ok] All quality checks passed"

check-all: check ## Back-compat alias for older docs/tools

license-check: ## Verify root and binding LICENSE-MIT, LICENSE-APACHE, and NOTICE files match
	@echo "Checking license and notice files..."
	@for file in LICENSE-MIT LICENSE-APACHE NOTICE; do \
		[ -f "$$file" ] && [ ! -L "$$file" ] || { echo "[!!] Missing or symlinked root $$file" >&2; exit 1; }; \
		for dir in $(GO_BINDINGS_DIR) $(TS_BINDINGS_DIR); do \
			[ -f "$$dir/$$file" ] && [ ! -L "$$dir/$$file" ] || { echo "[!!] Missing or symlinked $$dir/$$file" >&2; exit 1; }; \
			cmp -s "$$file" "$$dir/$$file" || { echo "[!!] $$dir/$$file differs from root $$file" >&2; exit 1; }; \
		done; \
	done
	@echo "[ok] License and notice files verified"

test: ## Run test suite
	@echo "Running tests..."
	$(CARGO) test --workspace --all-features
	@echo "[ok] Tests passed"

# goneat owns ancillary formats (see .goneat/assess.yaml); Rust stays cargo fmt.
# Python (.py gate scripts) is included: fulmen-toolbox goneat-tools-runner
# v0.5.0+ ships ruff, and goneat >= v0.5.15 fails closed if a needed formatter
# is missing. Pair GONEAT_VERSION with the CI image tag below.
fmt: ## Format code (cargo fmt + goneat format)
	@echo "Formatting Rust..."
	$(CARGO) fmt --all
	@GONEAT_BIN="$(GONEAT)"; \
	if [ -n "$$GONEAT_BIN" ]; then \
		echo "Formatting markdown, YAML, JSON, Python..."; \
		PATH="$(TOOL_PATH)" "$$GONEAT_BIN" format --quiet --fallback-sequential; \
	else \
		echo "[!!] goneat not found — run 'make bootstrap'"; \
		exit 1; \
	fi
	@echo "Formatting shell scripts (shfmt $(SHFMT_VERSION))..."
	@$(MAKE) --no-print-directory shfmt-run SHFMT_MODE=-w
	@echo "[ok] Formatting complete"

fmt-check: ## Check formatting without modifying
	@echo "Checking Rust formatting..."
	$(CARGO) fmt --all -- --check
	@GONEAT_BIN="$(GONEAT)"; \
	if [ -n "$$GONEAT_BIN" ]; then \
		echo "Checking markdown, YAML, JSON, Python formatting..."; \
		PATH="$(TOOL_PATH)" "$$GONEAT_BIN" format --check --quiet --fallback-sequential; \
	else \
		echo "[!!] goneat not found — run 'make bootstrap'"; \
		exit 1; \
	fi
	@echo "Checking shell script formatting (shfmt $(SHFMT_VERSION))..."
	@$(MAKE) --no-print-directory shfmt-run SHFMT_MODE=-d
	@echo "[ok] Formatting check passed"

# Shell scripts are found with find (not git ls-files) so the target works in
# CI containers where git refuses the checkout as dubious ownership. Hidden
# directories (worktrees, scratch), build output, and vendored deps are pruned.
# An empty list is an error so a broken lookup cannot pass vacuously.
SHFMT_MODE ?= -d
shfmt-run: shfmt-version-guard
	@list="$$(mktemp)"; trap 'rm -f "$$list"' EXIT; \
	find . \( -path './.*' -o -path ./target -o -path ./bin -o -path ./dist -o -name node_modules \) -prune \
		-o -type f -name '*.sh' -print0 > "$$list" || exit 1; \
	if [ ! -s "$$list" ]; then echo "[!!] no shell scripts found for shfmt"; exit 1; fi; \
	PATH="$(TOOL_PATH)" xargs -0 shfmt $(SHFMT_MODE) < "$$list"

shfmt-version-guard:
	@found="$$(PATH="$(TOOL_PATH)" shfmt --version 2>/dev/null || echo none)"; \
	if [ "$$found" != "$(SHFMT_VERSION)" ]; then \
		echo "[!!] shfmt $(SHFMT_VERSION) required (found: $$found) — run 'make bootstrap-format-tools'"; \
		exit 1; \
	fi

lint: ## Run linting (cargo clippy + goneat lint)
	@echo "Linting Rust..."
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings
	@GONEAT_BIN="$(GONEAT)"; \
	if [ -n "$$GONEAT_BIN" ]; then \
		echo "Linting YAML, shell, workflows..."; \
		PATH="$(TOOL_PATH)" "$$GONEAT_BIN" assess --categories lint --fail-on medium --ci-summary --log-level warn --output /dev/null --scope \
			--include '.github/workflows/**/*.yml' \
			--include '.github/workflows/**/*.yaml' \
			--include '.goneat/**/*.yaml' \
			--include '**/*.sh' \
			--include '**/Makefile'; \
	else \
		echo "[!!] goneat not found — run 'make bootstrap'"; \
		exit 1; \
	fi
	@echo "[ok] Linting passed"

check-windows: check-windows-msvc check-windows-gnu ## Run Windows target cargo checks (no link)
	@echo "[ok] Windows target checks passed"

check-windows-msvc: ## Windows target check: x86_64-pc-windows-msvc
	@echo "Checking Windows target (x86_64-pc-windows-msvc)..."
	rustup target add x86_64-pc-windows-msvc
	RUSTFLAGS="-Dwarnings" $(CARGO) check --workspace --exclude seclusor-ffi --target x86_64-pc-windows-msvc
	@echo "[ok] x86_64-pc-windows-msvc check passed"

check-windows-gnu: ## Windows target check: x86_64-pc-windows-gnu
	@echo "Checking Windows target (x86_64-pc-windows-gnu)..."
	rustup target add x86_64-pc-windows-gnu
	RUSTFLAGS="-Dwarnings" $(CARGO) check --workspace --exclude seclusor-ffi --target x86_64-pc-windows-gnu
	@echo "[ok] x86_64-pc-windows-gnu check passed"

msrv: ## Verify build with Minimum Supported Rust Version
	@echo "Checking MSRV (core crates)..."
	@echo "[--] MSRV not yet declared — will set after D2 when external deps are locked"

miri: ## Run Miri to detect undefined behavior in FFI crate (requires nightly)
	@echo "Running Miri..."
	@if rustup run nightly cargo miri --version >/dev/null 2>&1; then \
		rustup run nightly cargo miri test -p seclusor-core --lib && \
		rustup run nightly cargo miri test -p seclusor-ffi --lib; \
	else \
		echo "[!!] Miri not installed. Install with:"; \
		echo "  rustup +nightly component add miri"; \
		exit 1; \
	fi
	@echo "[ok] Miri passed"

deny: ## Run cargo-deny license checks (offline-safe, no advisory db fetch)
	@echo "Running cargo-deny..."
	@if command -v cargo-deny >/dev/null 2>&1; then \
		cargo-deny check licenses bans sources; \
	else \
		echo "[!!] cargo-deny not found (run 'make bootstrap')"; \
		exit 1; \
	fi
	@echo "[ok] cargo-deny passed"

deny-all: ## Run full cargo-deny checks (includes advisories; may require network)
	@echo "Running cargo-deny (all checks)..."
	@if command -v cargo-deny >/dev/null 2>&1; then \
		cargo-deny check; \
	else \
		echo "[!!] cargo-deny not found (run 'make bootstrap')"; \
		exit 1; \
	fi
	@echo "[ok] cargo-deny (all) passed"

audit: ## Run cargo-audit security scan
	@echo "Running cargo-audit..."
	@if command -v cargo-audit >/dev/null 2>&1; then \
		cargo-audit audit; \
	else \
		echo "[!!] cargo-audit not found (run 'make bootstrap')"; \
		exit 1; \
	fi
	@echo "[ok] cargo-audit passed"

# Advisory backstop for the accepted build-time proc-macro exceptions (RUSTSEC-2026-0173
# per SDR-0003 and RUSTSEC-2026-0374 per SDR-0004) and the age X25519-path residual
# (RUSTSEC-2026-0620 per SDR-0005). Deliberately kept OUT of `make ci`
# (which stays offline-safe) because advisory checks fetch the RustSec DB over the
# network. CI enforces this as a dedicated step so a new, unacknowledged advisory cannot
# hide behind the ID-pinned ignores. cargo-audit does not read deny.toml, so the --ignore
# IDs below MUST match deny.toml; drop each per its SDR-0003/SDR-0004/SDR-0005 removal
# condition (revisit at v0.3.0). Both committed locks are scanned. parity-check is a
# prerequisite because RUSTSEC-2026-0620 is ignored by ID: the full-identity manifest pin
# keeps the curve25519-dalek 5.x instance on a patched release (SDR-0005 §3).
ci-security: parity-check ## Run advisory + audit gates (network required; enforced in CI)
	@echo "Running advisory + audit gates..."
	@command -v cargo-deny >/dev/null 2>&1 || { echo "[!!] cargo-deny not found (run 'make bootstrap')"; exit 1; }
	@command -v cargo-audit >/dev/null 2>&1 || { echo "[!!] cargo-audit not found (run 'make bootstrap')"; exit 1; }
	cargo-deny check advisories
	cargo-audit audit --deny warnings --ignore RUSTSEC-2026-0173 --ignore RUSTSEC-2026-0374 --ignore RUSTSEC-2026-0620
	# The TS-native addon has its own tracked lockfile (independent crypto graph);
	# scan it too so a new advisory there cannot ship unremarked.
	cargo-audit audit --file bindings/typescript/native/Cargo.lock --deny warnings --ignore RUSTSEC-2026-0173 --ignore RUSTSEC-2026-0374 --ignore RUSTSEC-2026-0620
	@echo "[ok] advisory + audit gates passed"

check-locked-builds: ## Static guard: every artifact-producing cargo/zigbuild invocation enforces --locked (covers the workflow paths)
	@echo "Guarding artifact build paths for --locked..."
	python3 scripts/check-locked-artifact-builds.py
	@echo "Proving the guard rejects bypasses..."
	./scripts/negative-control-locked-guard.sh

check-child-env: ## Static guard: child env mutations only at ChildEnv chokepoint (008-A)
	@echo "Guarding child-env chokepoint inventory..."
	python3 scripts/check-child-env-chokepoint.py
	@echo "Proving the child-env guard rejects bypasses..."
	./scripts/negative-control-child-env-guard.sh

check-age-boundary: ## Only seclusor-crypto may depend on or name the age crate
	@echo "Checking age crate boundary..."
	@bad="$$(grep -lE '^(age[[:space:]]*=|\[([a-z-]+\.)?(dev-|build-)?dependencies\.age\])' \
		crates/*/Cargo.toml bindings/typescript/native/Cargo.toml \
		| grep -v '^crates/seclusor-crypto/Cargo.toml$$' || true)"; \
	if [ -n "$$bad" ]; then echo "[!!] age dependency outside seclusor-crypto: $$bad"; exit 1; fi; \
	bad="$$(grep -rnE '(\bage::|\buse age\b|extern crate age\b)' crates bindings/typescript/native/src \
		--include='*.rs' | grep -v '^crates/seclusor-crypto/' | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"; \
	if [ -n "$$bad" ]; then echo "[!!] age referenced outside seclusor-crypto:"; echo "$$bad"; exit 1; fi; \
	echo "[ok] age is used only inside seclusor-crypto"

check-workflow-pins: ## Verify workflow SHA-256 pins and read-only policy
	@echo "Checking workflow pins and read-only policy..."
	python3 -B -E scripts/release-workflow-pin.py check

workflow-pins-sync: ## Recompute config/release/release-workflow.sha256 after workflow edits
	python3 -B -E scripts/release-workflow-pin.py write

negative-control-locks: ## Prove the real build entrypoints fail on a stale lock (EPR-0001 conformance; resolves the graph, needs the registry index)
	@echo "Running lockfile-enforcement negative controls..."
	./scripts/negative-control-locks.sh
	@echo "[ok] every published-artifact entrypoint enforces its committed lock"

parity-check: ## Assert crypto-graph parity across build surfaces (EPR-0001 §4; reads locks only, no build/network)
	@echo "Checking cross-surface crypto-graph parity..."
	python3 scripts/parity-check.py --manifest ci/parity-manifest.toml

parity-manifest-regen: ## Regenerate the declared crypto component set in ci/parity-manifest.toml (review the diff)
	@echo "Regenerating crypto component set from the derivation..."
	python3 scripts/parity-check.py --manifest ci/parity-manifest.toml --regen

negative-control-parity: ## Prove the parity check rejects divergent/absent/undeclared crypto graphs (EPR-0002 §3/§4)
	@echo "Running crypto-graph parity negative controls..."
	./scripts/negative-control-parity.sh

# -----------------------------------------------------------------------------
# Build
# -----------------------------------------------------------------------------

build: embed-verify ## Build all crates (debug)
	@echo "Building (debug)..."
	$(CARGO) build --workspace
	@echo "[ok] Build complete"

build-release: ## Build all crates (release)
	@echo "Building (release)..."
	# Routed through the canonical artifact-build entrypoint so --locked is
	# structurally guaranteed for every published build (CLI -> homebrew/scoop);
	# the release build cannot silently regenerate a graph the audit gate never saw.
	# artifact-callsite: make-build-release
	./scripts/cargo-artifact-build.sh build --workspace
	@echo "[ok] Release build complete"

ffi-header: ## Generate C header from seclusor-ffi
	@echo "Generating FFI header..."
	@if command -v cbindgen >/dev/null 2>&1; then \
		cbindgen --config cbindgen.toml --crate seclusor-ffi --output crates/seclusor-ffi/seclusor.h; \
		echo "[ok] Generated crates/seclusor-ffi/seclusor.h"; \
	else \
		echo "[!!] cbindgen not found (cargo install cbindgen)"; \
		exit 1; \
	fi

build-ffi: ffi-header ## Build FFI library artifacts
	@echo "Building seclusor-ffi..."
	# Routed through the canonical artifact-build entrypoint (--locked). The FFI
	# static/shared libs feed the tracked Go prebuilts, so the Go surface's crypto
	# graph equals root by enforcement (not assumption), making root the parity
	# anchor for the CLI and Go surfaces.
	# artifact-callsite: make-build-ffi
	./scripts/cargo-artifact-build.sh build -p seclusor-ffi
	@echo "[ok] Built target/release/libseclusor_ffi.a and shared library variants"

go-bindings-sync: build-ffi ## Sync FFI header + static lib into Go bindings
	@echo "Syncing FFI artifacts for Go ($(GO_PLATFORM))..."
	@mkdir -p $(GO_BINDINGS_DIR)/include
	@mkdir -p $(GO_BINDINGS_DIR)/lib/local/$(GO_PLATFORM)
	@mkdir -p $(GO_BINDINGS_DIR)/lib/$(GO_PLATFORM)
	@cp crates/seclusor-ffi/seclusor.h $(GO_BINDINGS_DIR)/include/seclusor.h
	@cp target/release/libseclusor_ffi.a $(GO_BINDINGS_DIR)/lib/local/$(GO_PLATFORM)/libseclusor_ffi.a
	@./scripts/strip-ffi-bitcode.sh $(GO_BINDINGS_DIR)/lib/local/$(GO_PLATFORM)/libseclusor_ffi.a
	@echo "[ok] Synced Go binding artifacts into $(GO_BINDINGS_DIR)"

go-bindings-ci: ## Dispatch Go bindings prep workflow for current VERSION
	@echo "Dispatching Go bindings prep workflow for v$(VERSION)..."
	@gh workflow run go-bindings.yml -f version=$(VERSION)
	@echo "[ok] Workflow dispatched"

go-bindings-fetch: ## Download + verify Go bindings CI bundle into working tree
	./scripts/go-bindings-fetch-ci-artifacts.sh

go-build: go-bindings-sync ## Build Go bindings
	@echo "Building Go bindings..."
	@cd $(GO_BINDINGS_DIR) && GOWORK=off go build -tags seclusor_local ./...
	@echo "[ok] Go bindings build complete"

go-test: go-bindings-sync ## Run Go bindings tests
	@echo "Running Go bindings tests..."
	@cd $(GO_BINDINGS_DIR) && GOWORK=off go test -tags seclusor_local ./...
	@echo "[ok] Go bindings tests passed"

go-test-committed: ## Run Go bindings tests against committed prebuilt lib
	@echo "Running Go bindings tests against committed lib ($(GO_PLATFORM))..."
	@committed_lib="$(GO_BINDINGS_DIR)/lib/$(GO_PLATFORM)/libseclusor_ffi.a"; \
	if [ ! -f "$$committed_lib" ]; then \
		echo "[!!] Missing committed FFI lib: $$committed_lib"; \
		exit 1; \
	fi; \
	cd $(GO_BINDINGS_DIR) && GOWORK=off go test ./...
	@echo "[ok] Go bindings tests passed against committed lib"

ts-build: ## Build TypeScript bindings
	@echo "Building TypeScript bindings..."
	@cd $(TS_BINDINGS_DIR) && npm install && npm run build
	@echo "[ok] TypeScript bindings build complete"

ts-test: ## Run TypeScript bindings tests
	@echo "Running TypeScript bindings tests..."
	@cd $(TS_BINDINGS_DIR) && npm install && npm test
	@echo "[ok] TypeScript bindings tests passed"

embed-verify: ## Verify docs embed manifest/build pipeline
	@echo "Verifying embedded docs build pipeline..."
	@$(CARGO) check -p seclusor
	@$(CARGO) run -q -p seclusor -- docs list --format json >/dev/null
	@echo "[ok] Embedded docs verification passed"

clean: ## Remove build artifacts
	@echo "Cleaning..."
	$(CARGO) clean
	@rm -rf bin/
	@echo "[ok] Clean complete"

# -----------------------------------------------------------------------------
# Install
# -----------------------------------------------------------------------------

INSTALL_BINDIR ?= $(HOME)/.local/bin

install: build-release ## Install seclusor binary to INSTALL_BINDIR
	@echo "Installing seclusor to $(INSTALL_BINDIR)..."
	@mkdir -p "$(INSTALL_BINDIR)"
	@cp target/release/seclusor "$(INSTALL_BINDIR)/seclusor"
	@chmod 755 "$(INSTALL_BINDIR)/seclusor"
	@echo "[ok] Installed seclusor to $(INSTALL_BINDIR)/seclusor"

dogfood-cli: ## Run end-to-end CLI dogfooding matrix
	@echo "Running CLI dogfooding matrix..."
	@bash scripts/dogfood/cli-matrix.sh
	@echo "[ok] CLI dogfooding matrix passed"

# -----------------------------------------------------------------------------
# Pre-commit / Pre-push Hooks
# -----------------------------------------------------------------------------

precommit: fmt-check lint ## Run pre-commit checks (fast)
	@echo "[ok] Pre-commit checks passed"

prepush: repo-status check version-check go-test ts-test ## Run pre-push checks (thorough)
	@echo "[ok] Pre-push checks passed"

pr-final: ci test-release-controls go-test ts-test ## Final local PR gate before pushing a branch
	@echo "[ok] PR final gate passed"

repo-status: ## Fail if working tree has uncommitted changes (goneat assess repo-status)
	@GONEAT_BIN="$(GONEAT)"; \
	if [ -n "$$GONEAT_BIN" ]; then \
		PATH="$(TOOL_PATH)" "$$GONEAT_BIN" assess --categories repo-status --fail-on high --ci-summary --log-level warn; \
	else \
		echo "Checking working tree..."; \
		if [ -n "$$(git status --porcelain 2>/dev/null)" ]; then \
			echo "[!!] Working tree not clean — commit or stash changes before pushing"; \
			git status --short; \
			exit 1; \
		fi; \
		echo "[ok] Working tree is clean"; \
	fi

# -----------------------------------------------------------------------------
# Version Management
# -----------------------------------------------------------------------------

VERSION_FILE := VERSION

version: ## Print current version
	@echo "$(VERSION)"

version-patch: ## Bump patch version (0.1.0 -> 0.1.1)
	@current=$$(cat $(VERSION_FILE)); \
	major=$$(echo $$current | cut -d. -f1); \
	minor=$$(echo $$current | cut -d. -f2); \
	patch=$$(echo $$current | cut -d. -f3); \
	new_patch=$$((patch + 1)); \
	new_version="$$major.$$minor.$$new_patch"; \
	echo "$$new_version" > $(VERSION_FILE); \
	echo "Version bumped: $$current -> $$new_version"
	@$(MAKE) version-sync

version-minor: ## Bump minor version (0.1.0 -> 0.2.0)
	@current=$$(cat $(VERSION_FILE)); \
	major=$$(echo $$current | cut -d. -f1); \
	minor=$$(echo $$current | cut -d. -f2); \
	new_minor=$$((minor + 1)); \
	new_version="$$major.$$new_minor.0"; \
	echo "$$new_version" > $(VERSION_FILE); \
	echo "Version bumped: $$current -> $$new_version"
	@$(MAKE) version-sync

version-major: ## Bump major version (0.1.0 -> 1.0.0)
	@current=$$(cat $(VERSION_FILE)); \
	major=$$(echo $$current | cut -d. -f1); \
	new_major=$$((major + 1)); \
	new_version="$$new_major.0.0"; \
	echo "$$new_version" > $(VERSION_FILE); \
	echo "Version bumped: $$current -> $$new_version"
	@$(MAKE) version-sync

version-set: ## Set explicit version (V=X.Y.Z)
	@if [ -z "$(V)" ]; then \
		echo "Usage: make version-set V=1.2.3"; \
		exit 1; \
	fi
	@echo "$(V)" > $(VERSION_FILE)
	@echo "Version set to $(V)"
	@$(MAKE) version-sync

version-sync: ## Sync VERSION file to Cargo.toml and package.json
	@ver=$$(cat $(VERSION_FILE)); \
	if command -v cargo-set-version >/dev/null 2>&1; then \
		cargo set-version --workspace "$$ver"; \
		echo "[ok] Synced Cargo.toml to $$ver"; \
	else \
		echo "[!!] cargo-edit not installed (cargo install cargo-edit)"; \
		echo "Manual update required: set version = \"$$ver\" in Cargo.toml"; \
	fi
	@ver=$$(cat $(VERSION_FILE)); \
	ts_manifest="$(TS_BINDINGS_DIR)/native/Cargo.toml"; \
	if [ -f "$$ts_manifest" ]; then \
		cargo set-version --manifest-path "$$ts_manifest" "$$ver"; \
		sed -i.bak \
			-e 's#^\(seclusor-core = { path = "[^"]*", version = "\)[^"]*#\1'"$$ver"'#' \
			-e 's#^\(seclusor-crypto = { path = "[^"]*", version = "\)[^"]*#\1'"$$ver"'#' \
			-e 's#^\(seclusor-codec = { path = "[^"]*", version = "\)[^"]*#\1'"$$ver"'#' \
			-e 's#^\(seclusor-keyring = { path = "[^"]*", version = "\)[^"]*#\1'"$$ver"'#' \
			"$$ts_manifest"; \
		rm -f "$$ts_manifest.bak"; \
		cargo update --manifest-path "$$ts_manifest" --offline \
			-p seclusor-ts-napi \
			-p seclusor-core \
			-p seclusor-crypto \
			-p seclusor-codec \
			-p seclusor-keyring; \
		echo "[ok] Synced $$ts_manifest to $$ver"; \
	fi
	@ver=$$(cat $(VERSION_FILE)); \
	ts_root="$(TS_BINDINGS_DIR)"; \
	if [ -f "$$ts_root/package.json" ]; then \
		sed -i.bak 's/"version": "[^"]*"/"version": "'"$$ver"'"/' "$$ts_root/package.json"; \
		rm -f "$$ts_root/package.json.bak"; \
		echo "[ok] Synced $$ts_root/package.json to $$ver"; \
	fi

version-check: ## Validate version consistency across files
	@echo "Checking version consistency..."
	@file_ver=$$(cat $(VERSION_FILE) | tr -d '[:space:]'); \
	cargo_ver=$$($(CARGO) metadata --format-version 1 --no-deps 2>/dev/null | \
		grep -o '"version":"[^"]*"' | head -1 | cut -d'"' -f4); \
	if [ "$$file_ver" != "$$cargo_ver" ]; then \
		echo "[!!] VERSION file ($$file_ver) != Cargo.toml ($$cargo_ver)"; \
		exit 1; \
	fi
	@file_ver=$$(cat $(VERSION_FILE) | tr -d '[:space:]'); \
	ts_manifest="$(TS_BINDINGS_DIR)/native/Cargo.toml"; \
	if [ -f "$$ts_manifest" ]; then \
		native_ver=$$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$$ts_manifest" | head -1); \
		if [ "$$file_ver" != "$$native_ver" ]; then \
			echo "[!!] VERSION file ($$file_ver) != $$ts_manifest ($$native_ver)"; \
			exit 1; \
		fi; \
		if grep -E '^seclusor-(core|crypto|codec|keyring) = .*version = "' "$$ts_manifest" | \
			grep -Fv "version = \"$$file_ver\"" >/dev/null; then \
			echo "[!!] $$ts_manifest contains stale seclusor dependency versions"; \
			exit 1; \
		fi; \
	fi
	@file_ver=$$(cat $(VERSION_FILE) | tr -d '[:space:]'); \
	ts_package="$(TS_BINDINGS_DIR)/package.json"; \
	if [ -f "$$ts_package" ]; then \
		ts_ver=$$(sed -n 's/^[[:space:]]*"version": "\([^"]*\)".*/\1/p' "$$ts_package" | head -1); \
		if [ "$$file_ver" != "$$ts_ver" ]; then \
			echo "[!!] VERSION file ($$file_ver) != $$ts_package ($$ts_ver)"; \
			exit 1; \
		fi; \
	fi
	@echo "[ok] Version consistent: $(VERSION)"

# -----------------------------------------------------------------------------
# CI/CD
# -----------------------------------------------------------------------------

# test-release-controls runs in the dedicated Release & Provenance Controls GHA job
# (which carries gnupg, minisign, PyYAML, and decernor outside the goneat container).
ci: fmt-check lint test deny license-check version-check check-child-env check-age-boundary check-workflow-pins negative-control-embedded-docs parity-check ## Run container-safe CI quality checks
	@echo "[ok] CI checks passed"

release-check: version-check ## Version consistency + package check
	@echo "Checking release readiness..."
	@echo ""
	@echo "Packaging all workspace crates..."
	@$(CARGO) package --workspace
	@echo "[ok] All crates package successfully"
	@echo ""
	@echo "Release checklist:"
	@echo "  + Version consistency validated"
	@echo "  + All crates pass package check"
	@echo ""
	@echo "Next steps:"
	@echo "  1. make release-preflight"
	@echo "  2. make release-tag && make release-verify-tag"
	@echo "  3. After the cue: make release-push-tag && make release-verify-remote-tag"
	@echo "  4. Wait for read-only CI + release workflow"
	@echo "  5. RELEASE_RUN_ID=<id> RELEASE_RUN_ATTEMPT=<n> make release (download + sign + create draft)"

embedded-docs-sync: ## Refresh the packaged embedded-doc snapshot
	@SECLUSOR_UPDATE_EMBEDDED_DOCS=1 $(CARGO) check -p seclusor
	@echo "[ok] Packaged embedded-doc snapshot refreshed"

negative-control-embedded-docs: ## Prove embedded-doc fail-closed checks
	@./scripts/negative-control-embedded-docs.sh

# -----------------------------------------------------------------------------
# Release Signing
# -----------------------------------------------------------------------------
#
# Workflow:
# 1. Pre-tag: make release-preflight
# 2. The maintainer creates and verifies both signed tags, then pushes on cue
# 3. Wait for read-only GitHub Actions release workflow to stage artifact bundle
# 4. Sign and create draft locally: RELEASE_RUN_ID=<id> RELEASE_RUN_ATTEMPT=<n> make release
#
# Environment variables (configured by the release signer):
#   SECLUSOR_MINISIGN_KEY  - Path to minisign secret key (required)
#   SECLUSOR_MINISIGN_PUB  - Path to minisign public key (required)
#   SECLUSOR_RELEASE_COMMIT - Literal lowercase 40-hex reviewed release commit
#   SECLUSOR_PGP_KEY_ID    - Exact signing subkey selector (hex + !)
#   SECLUSOR_GPG_HOMEDIR   - GPG home outside any Git worktree
#   SECLUSOR_GPG_SIGNING_FINGERPRINT - Authorized 40-hex primary fingerprint
#   SECLUSOR_TAGGER_NAME / SECLUSOR_TAGGER_EMAIL - Infosec tagger identity
#   SECLUSOR_DECERNOR_BIN - Absolute path to tag-built decernor >= 0.1.8
#
# --- Bindings release workflow ---
# Go bindings:
#   Before tagging, run go-bindings.yml workflow (manual dispatch, read-only).
#   Fetch and digest-verify the staged FFI bundle locally via make go-bindings-fetch,
#   open a reviewed PR with the prebuilt libs, merge, then tag the merge commit.
#
# TypeScript bindings:
#   After tagging and signing, run typescript-napi-prebuilds.yml on the tag.
#   Then run typescript-npm-publish.yml with OIDC trusted publishing.

DIST_RELEASE := dist/release
SECLUSOR_RELEASE_TAG ?= v$(VERSION)
SECLUSOR_RELEASE_COMMIT ?=

# Signing keys (set via environment or vars file)
SECLUSOR_MINISIGN_KEY ?=
SECLUSOR_MINISIGN_PUB ?=
SECLUSOR_PGP_KEY_ID ?=
SECLUSOR_GPG_HOMEDIR ?=

release-guard-signing-env: ## Validate signing identity and exact release checkout
	@SECLUSOR_RELEASE_TAG="$(SECLUSOR_RELEASE_TAG)" SECLUSOR_RELEASE_COMMIT="$(SECLUSOR_RELEASE_COMMIT)" ./scripts/release-guard-signing-env.sh

release-tag: ## Create both signed tags locally; does not push
	@SECLUSOR_RELEASE_TAG="$(SECLUSOR_RELEASE_TAG)" SECLUSOR_RELEASE_COMMIT="$(SECLUSOR_RELEASE_COMMIT)" ./scripts/release-tag.sh

release-verify-tag: ## Verify both local signed tags
	@SECLUSOR_RELEASE_TAG="$(SECLUSOR_RELEASE_TAG)" SECLUSOR_RELEASE_COMMIT="$(SECLUSOR_RELEASE_COMMIT)" ./scripts/release-verify-tag.sh

release-push-tag: ## Push both signed tags atomically on maintainer cue
	@SECLUSOR_RELEASE_TAG="$(SECLUSOR_RELEASE_TAG)" SECLUSOR_RELEASE_COMMIT="$(SECLUSOR_RELEASE_COMMIT)" ./scripts/release-push-tag.sh

release-verify-remote-tag: ## Verify both GitHub tag objects and signatures
	@SECLUSOR_RELEASE_TAG="$(SECLUSOR_RELEASE_TAG)" SECLUSOR_RELEASE_COMMIT="$(SECLUSOR_RELEASE_COMMIT)" ./scripts/release-verify-remote-tag.sh

release-insert-anchors: ## Generate and verify committed public-key anchors (maintainer only)
	@./scripts/insert-expected-fingerprints.sh

release-stage-anchors: ## Stage committed anchors into the signed checksum set
	@./scripts/stage-release-anchors.sh $(DIST_RELEASE)

test-release-controls: ## Hermetic synthetic-key release control checks
	@./scripts/test-release-controls.sh

release-preflight: ## Verify all pre-tag requirements (REQUIRED before tagging)
	@echo "Running release preflight checks..."
	@echo ""
	@# Check 1: Working tree must be clean
	@if [ -n "$$(git status --porcelain 2>/dev/null)" ]; then \
		echo "[!!] Working tree not clean - commit or stash changes first"; \
		git status --short; \
		exit 1; \
	fi
	@echo "[ok] Working tree is clean"
	@# Check 2: Prepush quality gates (includes check-workflow-pins)
	@$(MAKE) prepush --silent
	@echo "[ok] Prepush checks passed"
	@# Check 3: Version sync (full check: VERSION, Cargo.toml)
	@$(MAKE) version-check --silent
	@echo "[ok] Version synced"
	@# Check 4: Release notes exist
	@version_file=$$(cat $(VERSION_FILE) 2>/dev/null); \
	release_notes="docs/releases/v$$version_file.md"; \
	if [ ! -f "$$release_notes" ]; then \
		echo "[!!] Release notes not found at $$release_notes"; \
		exit 1; \
	fi
	@echo "[ok] Release notes exist"
	@if [ ! -s keys/expected-fingerprints.txt ] || [ ! -s keys/expected-fingerprints.ndjson ] || \
		[ ! -s docs/security/release-signing-keys.asc ] || [ ! -s docs/security/seclusor-minisign.pub ] || \
		[ ! -s config/release/signing-subkey.txt ] || [ ! -s config/release/tagger-identity.txt ]; then \
		echo "[!!] Public signing pins or anchors are missing; run make release-insert-anchors"; exit 1; \
	fi
	@echo "[ok] Committed public signing pins and anchors exist"
	@$(MAKE) check-workflow-pins --silent
	@echo "[ok] Workflow SHA-256 pins verified"
	@$(MAKE) test-release-controls --silent
	@echo "[ok] Synthetic release controls passed"
	@# Check 5: Local/remote sync
	@echo "[..] Verifying local/remote sync..."; \
	git fetch origin >/dev/null 2>&1; \
	local_only=$$(git log --oneline origin/main..HEAD 2>/dev/null | wc -l | tr -d ' '); \
	remote_only=$$(git log --oneline HEAD..origin/main 2>/dev/null | wc -l | tr -d ' '); \
	if [ "$$local_only" -gt 0 ] || [ "$$remote_only" -gt 0 ]; then \
		echo "[!!] Local and remote are out of sync"; \
		if [ "$$local_only" -gt 0 ]; then \
			echo "    $$local_only local commit(s) not pushed"; \
		fi; \
		if [ "$$remote_only" -gt 0 ]; then \
			echo "    $$remote_only remote commit(s) not pulled"; \
		fi; \
		exit 1; \
	fi
	@echo "[ok] Local and remote are in sync"
	@echo ""
	@echo "[ok] All preflight checks passed - ready to tag"
	@version_file=$$(cat $(VERSION_FILE) 2>/dev/null); \
	echo "    Next: make release-tag, then make release-verify-tag"

release-clean: ## Remove dist/release contents and anchor state
	@echo "Cleaning release directory..."
	rm -rf $(DIST_RELEASE) $(DIST_RELEASE).anchor
	@echo "[ok] Release directory cleaned"

release-download: ## Download + verify CI release bundle from GitHub Actions
	@if [ -z "$(SECLUSOR_RELEASE_TAG)" ] || [ "$(SECLUSOR_RELEASE_TAG)" = "v" ]; then \
		echo "Error: No release tag found. Set SECLUSOR_RELEASE_TAG=vX.Y.Z"; \
		exit 1; \
	fi
	SECLUSOR_RELEASE_TAG="$(SECLUSOR_RELEASE_TAG)" SECLUSOR_RELEASE_COMMIT="$(SECLUSOR_RELEASE_COMMIT)" ./scripts/release-fetch-ci-artifacts.sh $(DIST_RELEASE)

release-checksums: ## Generate SHA256SUMS and SHA512SUMS
	./scripts/generate-checksums.sh $(DIST_RELEASE)

release-sign: ## Sign checksum manifests (requires SECLUSOR_MINISIGN_KEY)
	@if [ -z "$(SECLUSOR_MINISIGN_KEY)" ]; then \
		echo "Error: SECLUSOR_MINISIGN_KEY not set"; \
		echo ""; \
		echo "Configure the release signing environment"; \
		exit 1; \
	fi
	./scripts/sign-release-assets.sh $(SECLUSOR_RELEASE_TAG) $(DIST_RELEASE)

release-export-keys: ## Export public signing keys
	./scripts/export-release-keys.sh $(DIST_RELEASE)

release-verify-checksums: ## Verify checksums match artifacts
	@echo "Verifying checksums..."
	cd $(DIST_RELEASE) && shasum -a 256 -c SHA256SUMS
	@echo "[ok] Checksums verified"

release-verify-signatures: ## Verify minisign/PGP signatures
	./scripts/verify-signatures.sh $(DIST_RELEASE)

release-verify-keys: ## Verify exported keys are public-only
	./scripts/verify-public-keys.sh $(DIST_RELEASE)

release-verify: release-verify-checksums release-verify-signatures release-verify-keys ## Run all release verification
	@echo "[ok] All release verifications passed"

release-notes: ## Extract release notes to dist
	@mkdir -p "$(DIST_RELEASE)"; \
	if [ -f "$(DIST_RELEASE).anchor" ]; then \
		commit="$$(awk -F= '$$1 == "commit" { print $$2; exit }' "$(DIST_RELEASE).anchor")"; \
		if ! printf '%s' "$$commit" | grep -Eq '^[0-9a-f]{40}$$'; then \
			echo "[!!] $(DIST_RELEASE).anchor has missing or malformed commit"; exit 1; \
		fi; \
		if ! git cat-file -e "$$commit:docs/releases/$(SECLUSOR_RELEASE_TAG).md" 2>/dev/null; then \
			echo "[!!] Missing release notes at $$commit:docs/releases/$(SECLUSOR_RELEASE_TAG).md"; exit 1; \
		fi; \
		git cat-file blob "$$commit:docs/releases/$(SECLUSOR_RELEASE_TAG).md" > "$(DIST_RELEASE)/release-notes-$(SECLUSOR_RELEASE_TAG).md"; \
		echo "[ok] Extracted release notes from anchored commit $$commit"; \
	else \
		src="docs/releases/$(SECLUSOR_RELEASE_TAG).md"; \
		if [ -f "$$src" ]; then \
			cp "$$src" "$(DIST_RELEASE)/release-notes-$(SECLUSOR_RELEASE_TAG).md"; \
			echo "[ok] Copied release notes"; \
		else \
			echo "[--] No release notes found at $$src"; \
		fi; \
	fi

release-create-draft: release-verify release-notes ## Create verified draft release on GitHub
	SECLUSOR_RELEASE_TAG="$(SECLUSOR_RELEASE_TAG)" SECLUSOR_RELEASE_COMMIT="$(SECLUSOR_RELEASE_COMMIT)" ./scripts/release-create-draft.sh $(DIST_RELEASE)
	@echo ""
	@echo "Next steps:"
	@echo "  1. Complete four-eyes review on the draft release"
	@echo "  2. Undraft the release on GitHub"
	@echo "  3. make update-homebrew-formula"
	@echo "  4. make update-scoop-manifest"

release-upload: release-verify release-notes ## Upload provenance only (checksums, signatures, keys, notes) to existing draft
	./scripts/upload-release-assets.sh $(SECLUSOR_RELEASE_TAG) $(DIST_RELEASE)
	@echo ""
	@echo "Next steps:"
	@echo "  1. Undraft the release on GitHub"
	@echo "  2. make update-homebrew-formula"
	@echo "  3. make update-scoop-manifest"

release-upload-all: release-verify release-notes ## Upload all assets including platform binaries to existing draft
	./scripts/upload-release-assets.sh $(SECLUSOR_RELEASE_TAG) $(DIST_RELEASE) --all
	@echo ""
	@echo "Next steps:"
	@echo "  1. Undraft the release on GitHub"
	@echo "  2. make update-homebrew-formula"
	@echo "  3. make update-scoop-manifest"

update-homebrew-formula: ## Update homebrew-tap formula (requires sibling ../homebrew-tap)
	@echo "Updating Homebrew formula for seclusor $(VERSION)..."
	@echo ""
	@echo "  Repository: $(HOMEBREW_TAP_REPO)"
	@echo "  Expected path: $(HOMEBREW_TAP_DIR)"
	@echo ""
	@if [ ! -d "$(HOMEBREW_TAP_DIR)" ]; then \
		echo "[!!] $(HOMEBREW_TAP_DIR) directory not found"; \
		echo ""; \
		echo "Please clone the homebrew-tap repository:"; \
		echo "  cd .. && git clone $(HOMEBREW_TAP_REPO)"; \
		echo ""; \
		echo "Directory structure:"; \
		echo "  3leaps/"; \
		echo "    ├── seclusor/       (this repository)"; \
		echo "    ├── homebrew-tap/   (sibling)"; \
		echo "    └── scoop-bucket/   (sibling)"; \
		echo ""; \
		echo "Skipping Homebrew formula update."; \
	elif [ ! -f "$(HOMEBREW_TAP_DIR)/Formula/seclusor.rb" ]; then \
		echo "[!!] Formula not found: $(HOMEBREW_TAP_DIR)/Formula/seclusor.rb"; \
		echo "     Run: cd $(HOMEBREW_TAP_DIR) && make update APP=seclusor"; \
	else \
		echo "[ok] Sibling repository found: $(HOMEBREW_TAP_DIR)"; \
		$(MAKE) -C "$(HOMEBREW_TAP_DIR)" update APP=seclusor; \
		formula_ver=$$(grep 'version "' "$(HOMEBREW_TAP_DIR)/Formula/seclusor.rb" | head -1 | sed 's/.*version "//;s/".*//'); \
		if [ "$$formula_ver" != "$(VERSION)" ]; then \
			echo "[!!] Version mismatch: formula has $$formula_ver, expected $(VERSION)"; \
			echo "     Is the GitHub release published? Homebrew queries the latest published release."; \
			exit 1; \
		fi; \
		echo ""; \
		echo "[ok] Homebrew formula updated to $(VERSION)"; \
		echo ""; \
		echo "Next steps:"; \
		echo "  1. Review:  cd $(HOMEBREW_TAP_DIR) && git diff Formula/seclusor.rb"; \
		echo "  2. Audit:   cd $(HOMEBREW_TAP_DIR) && make audit APP=seclusor"; \
		echo "  3. Test:    cd $(HOMEBREW_TAP_DIR) && make test APP=seclusor"; \
		echo "  4. Commit:  cd $(HOMEBREW_TAP_DIR) && git add Formula/seclusor.rb && git commit -m 'Update seclusor to v$(VERSION)'"; \
		echo "  5. Push:    cd $(HOMEBREW_TAP_DIR) && git push"; \
	fi

update-scoop-manifest: ## Update scoop-bucket manifest (requires sibling ../scoop-bucket)
	@echo "Updating Scoop manifest for seclusor $(VERSION)..."
	@echo ""
	@echo "  Repository: $(SCOOP_BUCKET_REPO)"
	@echo "  Expected path: $(SCOOP_BUCKET_DIR)"
	@echo ""
	@if [ ! -d "$(SCOOP_BUCKET_DIR)" ]; then \
		echo "[!!] $(SCOOP_BUCKET_DIR) directory not found"; \
		echo ""; \
		echo "Please clone the scoop-bucket repository:"; \
		echo "  cd .. && git clone $(SCOOP_BUCKET_REPO)"; \
		echo ""; \
		echo "Directory structure:"; \
		echo "  3leaps/"; \
		echo "    ├── seclusor/       (this repository)"; \
		echo "    ├── homebrew-tap/   (sibling)"; \
		echo "    └── scoop-bucket/   (sibling)"; \
		echo ""; \
		echo "Skipping Scoop manifest update."; \
	elif [ ! -f "$(SCOOP_BUCKET_DIR)/bucket/seclusor.json" ]; then \
		echo "[!!] Manifest not found: $(SCOOP_BUCKET_DIR)/bucket/seclusor.json"; \
		echo "     Create the manifest first, then re-run."; \
	else \
		echo "[ok] Sibling repository found: $(SCOOP_BUCKET_DIR)"; \
		$(MAKE) -C "$(SCOOP_BUCKET_DIR)" update APP=seclusor VERSION=$(VERSION); \
		manifest_ver=$$(python3 -c "import json; print(json.load(open('$(SCOOP_BUCKET_DIR)/bucket/seclusor.json'))['version'])"); \
		if [ "$$manifest_ver" != "$(VERSION)" ]; then \
			echo "[!!] Version mismatch: manifest has $$manifest_ver, expected $(VERSION)"; \
			exit 1; \
		fi; \
		echo ""; \
		echo "[ok] Scoop manifest updated to $(VERSION)"; \
		echo ""; \
		echo "Next steps:"; \
		echo "  1. Review:  cd $(SCOOP_BUCKET_DIR) && git diff bucket/seclusor.json"; \
		echo "  2. Validate: python3 -m json.tool $(SCOOP_BUCKET_DIR)/bucket/seclusor.json >/dev/null"; \
		echo "  3. Commit:  cd $(SCOOP_BUCKET_DIR) && git add bucket/seclusor.json && git commit -m 'Update seclusor to v$(VERSION)'"; \
		echo "  4. Push:    cd $(SCOOP_BUCKET_DIR) && git push"; \
	fi

release: release-clean release-download release-stage-anchors release-checksums release-sign release-export-keys release-create-draft ## Full local signing + draft creation workflow (after read-only CI build)
	@echo "[ok] Draft release $(SECLUSOR_RELEASE_TAG) created and verified"
