# Project Wot top-level Makefile (GNU Make 3.81 compatible)

SHELL := /bin/sh

PREFIX ?= $(if $(WOT_PREFIX),$(WOT_PREFIX),$(HOME)/.local)
DESTDIR ?=

NATIVE_DIR := native
# Cargo runs inside $(NATIVE_DIR), so it resolves a relative CARGO_TARGET_DIR against that directory.
TARGET_DIR := $(if $(CARGO_TARGET_DIR),$(if $(filter /%,$(firstword $(CARGO_TARGET_DIR))),,$(NATIVE_DIR)/)$(CARGO_TARGET_DIR),$(NATIVE_DIR)/target)
PRIV_BIN_DIR := apps/wot_core/priv/bin
NATIVE_BINS := wot wot-engine wot-git wot-git-shim wot-node wot-sandbox-exec
CLI_BINS := wot wot-git-shim
SERVER_BINS := wot-engine wot-git

PROVE ?= prove
PROVE_JOBS ?= 4
PERF_SCALE ?= small
PERF_OUT ?= /tmp/wot-perf

# Stage binaries to sibling temp files before mv -f so running binaries are never overwritten
# in place (avoids ETXTBSY on Linux and Mach-O signature invalidation on macOS).
define ATOMIC_COPY_BINS
	for b in $(1); do \
		src="$(TARGET_DIR)/release/$$b"; \
		dest="$(2)/$$b"; \
		tmp=$$(mktemp "$$dest.tmp.XXXXXX") || exit 1; \
		if cp "$$src" "$$tmp" && chmod 0755 "$$tmp" && mv -f "$$tmp" "$$dest"; then \
			:; \
		else \
			rm -f "$$tmp"; \
			exit 1; \
		fi; \
	done
endef

.PHONY: all build-cli install-cli release-server build build-rust stage-bins build-web test-web gen-schema docs-build docs-serve lint test-rust test-erlang test-t test-git-compat test perf-quick perf help

all: build

build-cli:
	cd $(NATIVE_DIR) && cargo build --release -p wot_cli

install-cli: build-cli
	mkdir -p "$(DESTDIR)$(PREFIX)/bin" \
		"$(DESTDIR)$(PREFIX)/share/bash-completion/completions" \
		"$(DESTDIR)$(PREFIX)/share/zsh/site-functions" \
		"$(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d" \
		"$(DESTDIR)$(PREFIX)/share/wot/completions" \
		"$(DESTDIR)$(PREFIX)/share/man/man1"
	$(call ATOMIC_COPY_BINS,$(CLI_BINS),$(DESTDIR)$(PREFIX)/bin)
	for spec in \
		"bash:share/bash-completion/completions/wot" \
		"zsh:share/zsh/site-functions/_wot" \
		"fish:share/fish/vendor_completions.d/wot.fish" \
		"powershell:share/wot/completions/wot.ps1"; do \
		shell=$${spec%%:*}; \
		dest="$(DESTDIR)$(PREFIX)/$${spec#*:}"; \
		tmp=$$(mktemp "$$dest.tmp.XXXXXX") || exit 1; \
		if "$(TARGET_DIR)/release/wot" completions "$$shell" > "$$tmp" && chmod 0644 "$$tmp" && mv -f "$$tmp" "$$dest"; then \
			:; \
		else \
			rm -f "$$tmp"; \
			exit 1; \
		fi; \
	done
	"$(TARGET_DIR)/release/wot" manpages --out "$(DESTDIR)$(PREFIX)/share/man/man1"
	if [ -f config/workstation.toml.example ]; then \
		dest="$(DESTDIR)$(PREFIX)/share/wot/workstation.toml.example"; \
		tmp=$$(mktemp "$$dest.tmp.XXXXXX") || exit 1; \
		if cp config/workstation.toml.example "$$tmp" && chmod 0644 "$$tmp" && mv -f "$$tmp" "$$dest"; then \
			:; \
		else \
			rm -f "$$tmp"; \
			exit 1; \
		fi; \
	fi

release-server:
	cd $(NATIVE_DIR) && cargo build --release -p wot_engine -p wot_git
	mkdir -p $(PRIV_BIN_DIR)
	for b in $(filter-out $(SERVER_BINS),$(NATIVE_BINS)) wot-web; do \
		rm -f "$(PRIV_BIN_DIR)/$$b" "$(PRIV_BIN_DIR)/$$b.exe"; \
	done
	$(call ATOMIC_COPY_BINS,$(SERVER_BINS),$(PRIV_BIN_DIR))
	rebar3 as prod release

build-web:
	cd $(NATIVE_DIR) && cargo build --release -p wot_web
	cd web && npm run build

test-web: build-web
	cd $(NATIVE_DIR) && cargo test --release -p wot_web
	cd web && npm test

gen-schema:
	cd $(NATIVE_DIR) && cargo run --release -p wot_proto --example gen_schema

docs-build:
	mdbook build

docs-serve:
	mdbook serve --open

build-rust:
	cd $(NATIVE_DIR) && cargo build --release --bins

stage-bins: build-rust
	mkdir -p $(PRIV_BIN_DIR)
	$(call ATOMIC_COPY_BINS,$(NATIVE_BINS),$(PRIV_BIN_DIR))

build: stage-bins
	rebar3 compile

lint:
	cd $(NATIVE_DIR) && cargo clippy --all-targets -- -D warnings
	rebar3 dialyzer

test-rust:
	cd $(NATIVE_DIR) && cargo test --workspace --release

test-erlang: stage-bins
	rebar3 compile
	rebar3 ct --verbose

test-t: stage-bins
	$(PROVE) -j$(PROVE_JOBS) test/t/t[0-9]*.sh

test-git-compat: stage-bins
	./test/git-compat/run-upstream-corpus.sh --smoke

test: test-rust test-erlang test-t test-git-compat

perf-quick: stage-bins
	./test/perf/run.sh --quick --vs-git --out /tmp/wot-perf-smoke

perf: stage-bins
	./test/perf/run.sh --scale $(PERF_SCALE) --vs-git --out $(PERF_OUT)

help:
	@echo "User / Client Targets (Rust CLI only; no Erlang or server/node crates):"
	@echo "  build-cli        Build wot and wot-git-shim release binaries"
	@echo "  install-cli      Install wot, wot-git-shim, completions, and manpages to DESTDIR+PREFIX ($(PREFIX))"
	@echo "  docs-build       Build searchable HTML documentation book into ./book (requires mdbook)"
	@echo "  docs-serve       Serve documentation locally with live reload (requires mdbook)"
	@echo ""
	@echo "Operator / Developer Targets:"
	@echo "  release-server   Build wot-engine/wot-git and assemble portable ERTS wotd release"
	@echo "  build            Build all release native binaries, stage into $(PRIV_BIN_DIR), and compile Erlang/OTP"
	@echo "  build-rust       Build all release native binaries in $(NATIVE_DIR)"
	@echo "  stage-bins       Build all release native binaries and copy to $(PRIV_BIN_DIR)"
	@echo "  lint             Run cargo clippy (-D warnings) and rebar3 dialyzer"
	@echo "  test-rust        Run Rust workspace tests (--release)"
	@echo "  test-erlang      Run Erlang/OTP Common Test suites"
	@echo "  test-t           Run TAP shell tests via prove -j$(PROVE_JOBS)"
	@echo "  test-git-compat  Run upstream Git compatibility smoke corpus"
	@echo "  test             Run all test suites (Rust, Erlang, TAP, Git compat)"
	@echo "  perf-quick       Run quick performance smoke suite (--vs-git)"
	@echo "  perf             Run performance suite (PERF_SCALE=$(PERF_SCALE), PERF_OUT=$(PERF_OUT))"
	@echo ""
	@echo "Optional Web Forge Targets (Node 22+ only for UI; never needed for wot CLI or wotd):"
	@echo "  build-web        Build wot-web gateway binary and signed web/dist bundle"
	@echo "  test-web         Run wot_web integration/security tests and web/ unit tests"
	@echo "  gen-schema       Regenerate web/src/api/wot-api.schema.json and client.ts from wot_proto"
