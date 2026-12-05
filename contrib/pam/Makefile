# Build pam_rosec.so — the PAM module for rosec auto-unlock.
#
# Usage:
#   make                    # build pam_rosec.so
#   make test               # build + run test suite
#   make install            # install to /usr/lib/security/ + /etc/pam.d/
#   make DESTDIR=/pkg install  # for PKGBUILD packaging
#
# Override the helper path at compile time:
#   make ROSEC_PAM_UNLOCK_PATH=/usr/local/lib/rosec/rosec-pam-unlock

CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Wpedantic
LDFLAGS ?=
DESTDIR ?=
PREFIX ?= /usr

ROSEC_PAM_UNLOCK_PATH ?= /usr/lib/rosec/rosec-pam-unlock
ROSEC_PAM_VERIFY_LOGIN_PATH ?= $(PREFIX)/lib/rosec/rosec-verify-login

PAM_MODULE_DIR = $(PREFIX)/lib/security
PAM_CONFIG_DIR = /etc/pam.d

.PHONY: all clean install install-identity install-enrollment test

all: pam_rosec.so rosec-verify-login

rosec-verify-login: verify_login.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< -lpam

# ── Main PAM module ─────────────────────────────────────────────────

pam_rosec.so: pam_rosec.c peer_verifier.h
	$(CC) -shared -fPIC $(CFLAGS) $(LDFLAGS) \
		-DROSEC_PAM_UNLOCK_PATH='"$(ROSEC_PAM_UNLOCK_PATH)"' \
		-o $@ $< -lpam

# ── Test infrastructure ─────────────────────────────────────────────

# Mock auth module (simulates pam_unix — prompts for password, sets PAM_AUTHTOK)
pam_mock_auth.so: mock_pam_auth.c
	$(CC) -shared -fPIC $(CFLAGS) $(LDFLAGS) -o $@ $< -lpam

# Mock unlock helper (writes received password to file for verification)
mock_unlock_helper: mock_unlock_helper.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

# Build pam_rosec.so for tests with the mock helper path baked in
pam_rosec_test.so: pam_rosec.c peer_verifier.h mock_unlock_helper
	$(CC) -shared -fPIC $(CFLAGS) $(LDFLAGS) \
		-DROSEC_PAM_UNLOCK_PATH='"$(CURDIR)/mock_unlock_helper"' \
		-o pam_rosec.so $< -lpam

# Test binary
test_pam_rosec: test_pam_rosec.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< -lpam

# Run the test suite
test: pam_rosec_test.so pam_mock_auth.so mock_unlock_helper test_pam_rosec
	@echo ""
	@echo "Running pam_rosec test suite..."
	@echo ""
	./test_pam_rosec

# ── Install ─────────────────────────────────────────────────────────

# Source installs build without privileges, then install these artifacts as root.
CLI_BINDIR ?= /usr/local/bin
CLI_BUILD_DIR ?= ../../target/release
CLI_BINS := rosec rosecd rosec-prompt rosec-pam-unlock

.PHONY: install-cli uninstall-cli
install-cli:
	@for bin in $(CLI_BINS); do test -x "$(CLI_BUILD_DIR)/$$bin" || { echo "Missing $(CLI_BUILD_DIR)/$$bin" >&2; exit 1; }; done
	install -d -m755 "$(DESTDIR)$(CLI_BINDIR)"
	set -e; for bin in $(CLI_BINS); do install -m755 "$(CLI_BUILD_DIR)/$$bin" "$(DESTDIR)$(CLI_BINDIR)/$$bin"; done
	$(MAKE) install-identity ROSEC_PAM_UNLOCK_PATH="$(CLI_BINDIR)/rosec-pam-unlock"

uninstall-cli:
	set -e; for bin in $(CLI_BINS); do rm -f -- "$(DESTDIR)$(CLI_BINDIR)/$$bin"; done
	@set -e; service="$(DESTDIR)$(PREFIX)/share/dbus-1/system-services/org.rosec.PamIdentity1.service"; \
	if test -f "$$service" && grep -Fxq 'Exec=$(CLI_BINDIR)/rosec-pam-unlock --identity-service' "$$service"; then \
	    rm -f -- "$$service" "$(DESTDIR)$(PREFIX)/share/dbus-1/system.d/org.rosec.PamIdentity1.conf" \
	        "$(DESTDIR)$(PREFIX)/lib/systemd/system/rosec-pam-identity.service"; \
	fi

install-identity:
	install -Dm644 org.rosec.PamIdentity1.conf "$(DESTDIR)$(PREFIX)/share/dbus-1/system.d/org.rosec.PamIdentity1.conf"
	install -Dm644 org.rosec.PamIdentity1.service "$(DESTDIR)$(PREFIX)/share/dbus-1/system-services/org.rosec.PamIdentity1.service"
	install -Dm644 rosec-pam-identity.service "$(DESTDIR)$(PREFIX)/lib/systemd/system/rosec-pam-identity.service"
	sed -i 's|/usr/lib/rosec/rosec-pam-unlock|$(ROSEC_PAM_UNLOCK_PATH)|g' \
		"$(DESTDIR)$(PREFIX)/share/dbus-1/system-services/org.rosec.PamIdentity1.service" \
		"$(DESTDIR)$(PREFIX)/lib/systemd/system/rosec-pam-identity.service"

install-enrollment: rosec-verify-login
	install -Dm755 rosec-verify-login "$(DESTDIR)$(ROSEC_PAM_VERIFY_LOGIN_PATH)"
	install -Dm644 rosec-enroll "$(DESTDIR)$(PAM_CONFIG_DIR)/rosec-enroll"

install: pam_rosec.so install-enrollment
	install -Dm755 pam_rosec.so "$(DESTDIR)$(PAM_MODULE_DIR)/pam_rosec.so"
	install -Dm644 rosec "$(DESTDIR)$(PAM_CONFIG_DIR)/rosec"

# ── Clean ───────────────────────────────────────────────────────────

clean:
	rm -f rosec-verify-login pam_rosec.so pam_mock_auth.so mock_unlock_helper test_pam_rosec
	rm -rf /tmp/pam_rosec_test.*
