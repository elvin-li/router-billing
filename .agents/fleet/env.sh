# Shared environment for fleet lanes. Source it: . "/Users/elvin/Developer/路由器计费/.agents/fleet/env.sh"
export PATH="$HOME/sdk/go/bin:$HOME/go/bin:$PATH"
export GOTOOLCHAIN=local
# The CommandLineTools MacOSX27 SDK has .tbd files ld rejects ("unknown architecture arm64e.x1"),
# which breaks cgo links (go test -race). Pin the Xcode 26.2 SDK instead.
export SDKROOT="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX26.2.sdk"
export MACOSX_DEPLOYMENT_TARGET=26.2
# Keep each heavy command small: the machine is shared (10 cores, load often >100).
export GOFLAGS="-p=2"
export GOMAXPROCS="${GOMAXPROCS:-3}"
export FLEET_DIR="/Users/elvin/Developer/路由器计费/.agents/fleet"
export FLEET_SLOTS="${FLEET_SLOTS:-3}"
