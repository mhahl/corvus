VERSION        ?= 0.1.0
RUNTIME        ?= $(shell command -v podman >/dev/null 2>&1 && echo podman || echo docker)
FEDORA_VERSION ?= $(shell awk -F= '/^ID=/{id=$$2} /^VERSION_ID=/{v=$$2} END{gsub(/"/,"",id); gsub(/"/,"",v); print (id=="fedora" && v!="") ? v : "latest"}' /etc/os-release 2>/dev/null || echo latest)

.PHONY: help \
	rpm-cli rpm-cli-el10 rpm-cli-fedora \
	rpm-agent rpm-agent-el9 rpm-agent-el10 rpm-agent-fedora \
	rpm-all test-cli test-agent \
	dev-build dev-up dev-down dev-reload \
	dr-backup dr-restore dr-drill \
	bump-version clean

help:
	@echo "Corvus monorepo targets:"
	@echo ""
	@echo "  CLI RPMs (cli/):"
	@echo "    make rpm-cli            Build corvus-cli RPM natively"
	@echo "    make rpm-cli-el10       Build & smoke-test corvus-cli RPM (almalinux:10)"
	@echo "    make rpm-cli-fedora     Build & smoke-test corvus-cli RPM (fedora:latest)"
	@echo ""
	@echo "  Agent RPMs (agent/):"
	@echo "    make rpm-agent          Build corvus-agent RPM natively"
	@echo "    make rpm-agent-el9      Build & smoke-test corvus-agent RPM (almalinux:9)"
	@echo "    make rpm-agent-el10     Build & smoke-test corvus-agent RPM (almalinux:10)"
	@echo "    make rpm-agent-fedora   Build & smoke-test corvus-agent RPM (fedora:latest)"
	@echo ""
	@echo "  Combined & Tests:"
	@echo "    make rpm-all            Build EL10 & Fedora RPMs for both CLI and Agent"
	@echo "    make test-cli           Run corvus-cli unit tests"
	@echo "    make test-agent         Run corvus-agent unit tests"
	@echo ""
	@echo "  Local Dev Stack:"
	@echo "    make dev-build          Build localhost/corvus:dev container image"
	@echo "    make dev-up             Start local stack (PostgreSQL, OIDC, Corvus, oauth2-proxy)"
	@echo "    make dev-reload         Reload corvus-app container"
	@echo "    make dev-down           Stop local stack"
	@echo ""
	@echo "  Backup & Disaster Recovery:"
	@echo "    make dr-backup          Create encrypted snapshot of local stack into ./backups"
	@echo "    make dr-restore BACKUP=<path>  Restore snapshot into local stack"
	@echo "    make dr-drill BACKUP=<path>    Run isolated ephemeral PostgreSQL 16 DR drill"
	@echo ""
	@echo "  Release & Cleanup:"
	@echo "    make bump-version VERSION=1.0.0   Bump all package/RPM/Makefile versions"
	@echo "    make clean                        Clean cli/ and agent/ build artifacts"

rpm-cli:
	$(MAKE) -C cli rpm VERSION="$(VERSION)"

rpm-cli-el10:
	$(MAKE) -C cli rpm-el10 VERSION="$(VERSION)" RUNTIME="$(RUNTIME)"

rpm-cli-fedora:
	$(MAKE) -C cli rpm-fedora VERSION="$(VERSION)" RUNTIME="$(RUNTIME)" FEDORA_VERSION="$(FEDORA_VERSION)"

rpm-agent:
	$(MAKE) -C agent rpm VERSION="$(VERSION)"

rpm-agent-el9:
	$(MAKE) -C agent rpm-el9 VERSION="$(VERSION)" RUNTIME="$(RUNTIME)"

rpm-agent-el10:
	$(MAKE) -C agent rpm-el10 VERSION="$(VERSION)" RUNTIME="$(RUNTIME)"

rpm-agent-fedora:
	$(MAKE) -C agent rpm-fedora VERSION="$(VERSION)" RUNTIME="$(RUNTIME)" FEDORA_VERSION="$(FEDORA_VERSION)"

rpm-all: rpm-cli-el10 rpm-cli-fedora rpm-agent-el10 rpm-agent-fedora

test-cli:
	$(MAKE) -C cli test

test-agent:
	$(MAKE) -C agent test

dev-build:
	$(RUNTIME) build --build-arg INSTALL_DEV=true -t localhost/corvus:dev ./server

dev-up:
	CONTAINER_RUNTIME="$(RUNTIME)" ./scripts/dev-stack.sh up

dev-reload:
	CONTAINER_RUNTIME="$(RUNTIME)" ./scripts/dev-stack.sh reload-app

dev-down:
	CONTAINER_RUNTIME="$(RUNTIME)" ./scripts/dev-stack.sh down

dr-backup:
	CONTAINER_RUNTIME="$(RUNTIME)" ./scripts/dr-backup.sh

dr-restore:
	@test -n "$(BACKUP)" || (echo "Usage: make dr-restore BACKUP=./backups/corvus-backup-*.corvus-backup.enc" && exit 1)
	CONTAINER_RUNTIME="$(RUNTIME)" ./scripts/dr-restore.sh --backup "$(BACKUP)" --clean --confirm-overwrite

dr-drill:
	@test -n "$(BACKUP)" || (echo "Usage: make dr-drill BACKUP=./backups/corvus-backup-*.corvus-backup.enc" && exit 1)
	CONTAINER_RUNTIME="$(RUNTIME)" ./scripts/dr-drill.sh --backup "$(BACKUP)"

bump-version:
	python3 scripts/bump-version.py "$(VERSION)"

clean:
	$(MAKE) -C cli clean
	$(MAKE) -C agent clean
