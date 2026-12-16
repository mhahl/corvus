VERSION        ?= 0.1.0
RUNTIME        ?= $(shell command -v podman >/dev/null 2>&1 && echo podman || echo docker)
DIST_DIR       ?= dist
FEDORA_VERSION ?= $(shell awk -F= '/^ID=/{id=$$2} /^VERSION_ID=/{v=$$2} END{gsub(/"/,"",id); gsub(/"/,"",v); print (id=="fedora" && v!="") ? v : "latest"}' /etc/os-release 2>/dev/null || echo latest)

.PHONY: help test lint tarball rpm rpm-el9 rpm-el10 rpm-fedora rpm-all install-rpm clean

help:
	@echo "corvus-agent build targets:"
	@echo "  make test         Run unit tests"
	@echo "  make lint         Run ruff linter"
	@echo "  make tarball      Build portable Linux/FreeBSD tarball in $(DIST_DIR)/tar"
	@echo "  make rpm          Build noarch + SRPM natively with host rpmbuild"
	@echo "  make rpm-el9      Build & smoke-test RPM in almalinux:9 container"
	@echo "  make rpm-el10     Build & smoke-test RPM in almalinux:10 container"
	@echo "  make rpm-fedora   Build & smoke-test RPM in fedora:$(FEDORA_VERSION) container (override FEDORA_VERSION=)"
	@echo "  make rpm-all      Build & smoke-test EL9, EL10, and Fedora RPMs"
	@echo "  make install-rpm  Install built noarch RPM locally with sudo dnf"
	@echo "  make clean        Remove build artifacts"

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

lint:
	ruff check src tests

tarball:
	./scripts/build-tarball.sh "$(VERSION)" "$(DIST_DIR)/tar"

rpm:
	./scripts/build-rpm.sh "$(VERSION)" "$(DIST_DIR)/rpm"

rpm-el9:
	@mkdir -p "$(CURDIR)/$(DIST_DIR)/rpm-el9" && rm -f "$(CURDIR)/$(DIST_DIR)/rpm-el9"/*.rpm
	$(RUNTIME) run --rm \
		-v "$(CURDIR):/src:ro,z" \
		-v "$(CURDIR)/$(DIST_DIR)/rpm-el9:/out:Z" \
		docker.io/library/almalinux:9 bash -euo pipefail -c '\
			dnf install -y epel-release || true; \
			dnf install -y rpm-build python3-devel python3-setuptools systemd-rpm-macros tar gzip openssh shadow-utils; \
			cp -a /src /tmp/work; \
			cd /tmp/work; \
			./scripts/build-rpm.sh "$(VERSION)" /out; \
			dnf install -y --setopt=tsflags= /out/corvus-agent-*.noarch.rpm; \
			corvus-agent --version; \
			corvus-agent check-config --offline; \
			ls /usr/share/man/man8/corvus-agent.8* /usr/share/man/man5/corvus-agent.toml.5*'

rpm-el10:
	@mkdir -p "$(CURDIR)/$(DIST_DIR)/rpm-el10" && rm -f "$(CURDIR)/$(DIST_DIR)/rpm-el10"/*.rpm
	$(RUNTIME) run --rm \
		-v "$(CURDIR):/src:ro,z" \
		-v "$(CURDIR)/$(DIST_DIR)/rpm-el10:/out:Z" \
		docker.io/library/almalinux:10 bash -euo pipefail -c '\
			dnf install -y rpm-build python3-devel python3-pip python3-setuptools python3-wheel systemd-rpm-macros tar gzip openssh shadow-utils; \
			cp -a /src /tmp/work; \
			cd /tmp/work; \
			./scripts/build-rpm.sh "$(VERSION)" /out; \
			dnf install -y --setopt=tsflags= /out/corvus-agent-*.noarch.rpm; \
			corvus-agent --version; \
			corvus-agent check-config --offline; \
			ls /usr/share/man/man8/corvus-agent.8* /usr/share/man/man5/corvus-agent.toml.5*'

rpm-fedora:
	@mkdir -p "$(CURDIR)/$(DIST_DIR)/rpm-fedora" && rm -f "$(CURDIR)/$(DIST_DIR)/rpm-fedora"/*.rpm
	$(RUNTIME) run --rm \
		-v "$(CURDIR):/src:ro,z" \
		-v "$(CURDIR)/$(DIST_DIR)/rpm-fedora:/out:Z" \
		registry.fedoraproject.org/fedora:$(FEDORA_VERSION) bash -euo pipefail -c '\
			dnf install -y rpm-build python3-devel python3-pip python3-setuptools python3-wheel systemd-rpm-macros tar gzip openssh shadow-utils; \
			cp -a /src /tmp/work; \
			cd /tmp/work; \
			./scripts/build-rpm.sh "$(VERSION)" /out; \
			dnf install -y --setopt=tsflags= /out/corvus-agent-*.noarch.rpm; \
			corvus-agent --version; \
			corvus-agent check-config --offline; \
			ls /usr/share/man/man8/corvus-agent.8* /usr/share/man/man5/corvus-agent.toml.5*'

rpm-all: rpm-el9 rpm-el10 rpm-fedora

install-rpm:
	@RPM_FILE=$$(ls -t $(DIST_DIR)/rpm/corvus-agent-*.noarch.rpm $(DIST_DIR)/rpm-fedora/corvus-agent-*.noarch.rpm $(DIST_DIR)/rpm-el10/corvus-agent-*.noarch.rpm $(DIST_DIR)/rpm-el9/corvus-agent-*.noarch.rpm 2>/dev/null | head -n1); \
	if [ -z "$$RPM_FILE" ]; then \
		echo "No built RPM found. Run 'make rpm', 'make rpm-fedora', 'make rpm-el10', or 'make rpm-el9' first." >&2; \
		exit 1; \
	fi; \
	echo "Installing $$RPM_FILE..."; \
	sudo dnf install -y "$$RPM_FILE"

clean:
	rm -rf "$(DIST_DIR)" build *.egg-info src/*.egg-info
