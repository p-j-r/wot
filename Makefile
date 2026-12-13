# Project Wot top-level Makefile (GNU Make 3.81 compatible)

SHELL := /bin/sh

PREFIX ?= $(HOME)/.local
DESTDIR ?=

NATIVE_DIR := native
PRIV_BIN_DIR := apps/wot_core/priv/bin
NATIVE_BINS := wot wot-engine wot-git wot-git-shim wot-node wot-sandbox-exec
CLI_BINS := wot wot-git-shim
SERVER_BINS := wot-engine wot-git

PROVE ?= prove
PROVE_JOBS ?= 4
PERF_SCALE ?= small
PERF_OUT ?= /tmp/wot-perf

.PHONY: all build-cli install-cli release-server build build-rust stage-bins lint test-rust test-erlang test-t test-git-compat test perf-quick perf help

all: build

build-cli:
	cd $(NATIVE_DIR) && cargo build --release -p wot_cli

install-cli: build-cli
	mkdir -p "$(DESTDIR)$(PREFIX)/bin" \
		"$(DESTDIR)$(PREFIX)/share/bash-completion/completions" \
		"$(DESTDIR)$(PREFIX)/share/zsh/site-functions" \
		"$(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d" \
		"$(DESTDIR)$(PREFIX)/share/man/man1"
	for b in $(CLI_BINS); do \
		cp "$(NATIVE_DIR)/target/release/$$b" "$(DESTDIR)$(PREFIX)/bin/$$b" && \
		chmod +x "$(DESTDIR)$(PREFIX)/bin/$$b" || exit 1; \
	done
	"$(NATIVE_DIR)/target/release/wot" completions bash > "$(DESTDIR)$(PREFIX)/share/bash-completion/completions/wot"
	"$(NATIVE_DIR)/target/release/wot" completions zsh > "$(DESTDIR)$(PREFIX)/share/zsh/site-functions/_wot"
	"$(NATIVE_DIR)/target/release/wot" completions fish > "$(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d/wot.fish"
	"$(NATIVE_DIR)/target/release/wot" manpages --out "$(DESTDIR)$(PREFIX)/share/man/man1"

release-server:
	cd $(NATIVE_DIR) && cargo build --release -p wot_engine -p wot_git
	mkdir -p $(PRIV_BIN_DIR)
	for b in $(SERVER_BINS); do \
		cp "$(NATIVE_DIR)/target/release/$$b" "$(PRIV_BIN_DIR)/$$b" && \
		chmod +x "$(PRIV_BIN_DIR)/$$b" || exit 1; \
	done
	rebar3 as prod release

build-rust:
	cd $(NATIVE_DIR) && cargo build --release --bins

stage-bins: build-rust
	mkdir -p $(PRIV_BIN_DIR)
	for b in $(NATIVE_BINS); do \
		cp "$(NATIVE_DIR)/target/release/$$b" "$(PRIV_BIN_DIR)/$$b" && \
		chmod +x "$(PRIV_BIN_DIR)/$$b" || exit 1; \
	done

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
