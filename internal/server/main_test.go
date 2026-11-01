package server

import (
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// TestMain lowers the bcrypt work factor for the whole package. At the
// production cost (10) a single 2FA enrollment hashes 10 backup codes, which
// takes seconds under -race and pushed the suite past go test's 10-minute
// timeout. Hash verification is cost-independent, so behaviour is unchanged.
func TestMain(m *testing.M) {
	bcryptCost = bcrypt.MinCost
	os.Exit(m.Run())
}
