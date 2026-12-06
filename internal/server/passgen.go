package server

import (
	"crypto/rand"

	"golang.org/x/crypto/bcrypt"
)

// pwAlphabet omits visually ambiguous characters (0/O, 1/I/l).
const pwAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func randomPassword(n int) string {
	if n <= 0 {
		n = 10
	}
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	for i, b := range buf {
		buf[i] = pwAlphabet[int(b)%len(pwAlphabet)]
	}
	return string(buf)
}

// bcryptCost controls the bcrypt work factor across package server (lowered in TestMain).
var bcryptCost = bcrypt.DefaultCost

func bcryptHash(p string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(p), bcryptCost)
	return string(h), err
}

func bcryptMatch(hash, plain string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}
