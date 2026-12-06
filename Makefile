export COPYFILE_DISABLE := 1

APP          := router-billing
BUILD_DIR    := build
VERSION      := $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
LDFLAGS      := -s -w -X main.version=$(VERSION)
GOFLAGS      := -trimpath -ldflags="$(LDFLAGS)"
MIPSLE_CC    ?= mipsel-linux-musl-gcc
TAR_EXCLUDES := --exclude='.DS_Store' --exclude='._*'

.PHONY: all deps fmt vet test local arm64 armv7 mipsle build-arm64 build-mipsle pack-arm64 pack-mipsle ipk clean

all: arm64

deps:
	go mod tidy

fmt:
	gofmt -w .

vet:
	go vet ./...

test:
	go test ./...

local:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build $(GOFLAGS) -o $(BUILD_DIR)/$(APP) ./cmd/router-billing

arm64:
	mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(GOFLAGS) -o $(BUILD_DIR)/$(APP)-arm64 ./cmd/router-billing

build-arm64: arm64

armv7:
	mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build $(GOFLAGS) -o $(BUILD_DIR)/$(APP)-armv7 ./cmd/router-billing

# OpenWrt ramips/mt7621 (mipsle): modernc.org/sqlite lacks mipsle support,
# so cross-compile statically with cgo (mattn/go-sqlite3).
mipsle:
	mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=1 CC=$(MIPSLE_CC) \
		go build -trimpath -tags "netgo osusergo sqlite_omit_load_extension" \
		-ldflags="$(LDFLAGS) -linkmode external -extldflags '-static'" \
		-o $(BUILD_DIR)/$(APP)-mipsle ./cmd/router-billing

build-mipsle: mipsle

# Stage and pack a standalone router tarball for scp + install.sh deployment.
define pack_tarball
	rm -rf $(BUILD_DIR)/pkg-$(1) && mkdir -p $(BUILD_DIR)/pkg-$(1)/$(APP)/openwrt
	install -m 0755 $(BUILD_DIR)/$(APP)-$(1) $(BUILD_DIR)/pkg-$(1)/$(APP)/$(APP)
	install -m 0644 config.example.yaml $(BUILD_DIR)/pkg-$(1)/$(APP)/config.example.yaml
	install -m 0755 deploy/openwrt/install.sh $(BUILD_DIR)/pkg-$(1)/$(APP)/install.sh
	cp -r web $(BUILD_DIR)/pkg-$(1)/$(APP)/
	cp -r deploy/openwrt/etc deploy/openwrt/usr $(BUILD_DIR)/pkg-$(1)/$(APP)/openwrt/
	install -m 0755 deploy/openwrt/uninstall.sh $(BUILD_DIR)/pkg-$(1)/$(APP)/openwrt/uninstall.sh
	tar $(TAR_EXCLUDES) -czf $(BUILD_DIR)/$(APP)-$(1).tar.gz -C $(BUILD_DIR)/pkg-$(1) $(APP)
	@echo "==> $(BUILD_DIR)/$(APP)-$(1).tar.gz"
endef

pack-arm64: arm64
	$(call pack_tarball,arm64)

pack-mipsle: mipsle
	$(call pack_tarball,mipsle)

clean:
	rm -rf $(BUILD_DIR)

# Build an opkg .ipk archive (ar of debian-binary + control.tar.gz + data.tar.gz).
ipk: arm64
	rm -rf $(BUILD_DIR)/ipk && mkdir -p $(BUILD_DIR)/ipk
	install -d $(BUILD_DIR)/ipk/data/usr/bin \
	           $(BUILD_DIR)/ipk/data/etc/router-billing \
	           $(BUILD_DIR)/ipk/data/etc/init.d \
	           $(BUILD_DIR)/ipk/data/etc/uci-defaults \
	           $(BUILD_DIR)/ipk/data/usr/share/router-billing/web/templates \
	           $(BUILD_DIR)/ipk/data/usr/share/router-billing/web/static \
	           $(BUILD_DIR)/ipk/data/var/lib/router-billing
	install -m 0755 $(BUILD_DIR)/$(APP)-arm64 $(BUILD_DIR)/ipk/data/usr/bin/$(APP)
	install -m 0644 config.example.yaml $(BUILD_DIR)/ipk/data/etc/router-billing/config.yaml
	cp -r web/templates/. $(BUILD_DIR)/ipk/data/usr/share/router-billing/web/templates/
	cp -r web/static/.    $(BUILD_DIR)/ipk/data/usr/share/router-billing/web/static/
	install -m 0755 deploy/openwrt/etc/init.d/router-billing $(BUILD_DIR)/ipk/data/etc/init.d/router-billing
	install -m 0755 deploy/openwrt/etc/uci-defaults/99-router-billing-ssid $(BUILD_DIR)/ipk/data/etc/uci-defaults/99-router-billing-ssid
	install -m 0755 deploy/openwrt/usr/share/router-billing/firewall-billing.sh $(BUILD_DIR)/ipk/data/usr/share/router-billing/firewall-billing.sh
	install -m 0755 deploy/openwrt/usr/share/router-billing/setup-secure-ssid.sh $(BUILD_DIR)/ipk/data/usr/share/router-billing/setup-secure-ssid.sh
	install -d $(BUILD_DIR)/ipk/control
	install -m 0644 deploy/openwrt/ipk/control $(BUILD_DIR)/ipk/control/control
	install -m 0755 deploy/openwrt/ipk/postinst $(BUILD_DIR)/ipk/control/postinst
	install -m 0755 deploy/openwrt/ipk/prerm $(BUILD_DIR)/ipk/control/prerm
	install -m 0644 deploy/openwrt/ipk/conffiles $(BUILD_DIR)/ipk/control/conffiles
	cd $(BUILD_DIR)/ipk/data && tar $(TAR_EXCLUDES) --owner=0 --group=0 -czf ../data.tar.gz .
	cd $(BUILD_DIR)/ipk/control && tar $(TAR_EXCLUDES) --owner=0 --group=0 -czf ../control.tar.gz .
	echo '2.0' > $(BUILD_DIR)/ipk/debian-binary
	cd $(BUILD_DIR)/ipk && ar -rcS ../$(APP)_$(VERSION)_aarch64_generic.ipk debian-binary control.tar.gz data.tar.gz
	@echo "==> $(BUILD_DIR)/$(APP)_$(VERSION)_aarch64_generic.ipk ($$(ls -lh $(BUILD_DIR)/$(APP)_$(VERSION)_aarch64_generic.ipk | awk '{print $$5}'))"
