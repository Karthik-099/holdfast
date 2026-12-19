package server

import (
	"crypto/fips140"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Passwords are hashed with Argon2id (RFC 9106) at OWASP's recommended minimum: 19 MiB, 2 passes, 1 lane.
// Hashes are stored in the PHC string format, so parameters can be raised later and older hashes still verify.
// bcrypt hashes from earlier versions verify too and are replaced on the next successful sign-in.
const (
	argonMem     = 19 * 1024 // KiB
	argonTime    = 2
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
	maxPassword  = 1024 // bytes; longer inputs are refused rather than hashed
	// FIPS builds hash with PBKDF2-HMAC-SHA256 (SP 800-132), an approved algorithm, at OWASP's 600,000 iterations.
	pbkdf2Iter    = 600_000
	pbkdf2MaxIter = 10_000_000 // a tampered row must not make sign-in a CPU bomb
)

// useFIPSHash picks PBKDF2 for new hashes; FIPS 140-3 mode (GOFIPS140 build or GODEBUG=fips140=on) turns it on.
var useFIPSHash = fips140.Enabled

// argonHash returns a fresh hash in the current format: Argon2id, or PBKDF2-SHA256 in FIPS mode.
func argonHash(pw string) string {
	if useFIPSHash() {
		return pbkdf2Hash(pw)
	}
	return argon2idHash(pw)
}

func pbkdf2Hash(pw string) string {
	salt := make([]byte, argonSaltLen)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, argonKeyLen)
	if err != nil { // only for parameters FIPS forbids; ours are fixed and allowed
		panic(err)
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$pbkdf2-sha256$i=%d$%s$%s", pbkdf2Iter, enc.EncodeToString(salt), enc.EncodeToString(key))
}

func argon2idHash(pw string) string {
	salt := make([]byte, argonSaltLen)
	rand.Read(salt)
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMem, argonThreads, argonKeyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMem, argonTime, argonThreads, enc.EncodeToString(salt), enc.EncodeToString(key))
}

// checkPassword verifies pw against a stored hash. rehash is true when the hash is valid but weaker than the
// current parameters (bcrypt, or Argon2id with smaller settings), so the caller should store a fresh one.
func checkPassword(hash, pw string) (ok, rehash bool) {
	if len(pw) > maxPassword {
		return false, false
	}
	if strings.HasPrefix(hash, "$2") {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil, true
	}
	parts := strings.Split(hash, "$")
	if len(parts) == 5 && parts[1] == "pbkdf2-sha256" {
		return checkPBKDF2(parts, pw)
	}
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 ||
		m > 1<<20 || t > 16 { // bounds stop a tampered row from making sign-in a memory bomb
		return false, false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) < 16 || len(want) > 64 {
		return false, false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want))) //nolint:gosec // G115: len(want) <= 64
	ok = subtle.ConstantTimeCompare(got, want) == 1
	return ok, ok && (useFIPSHash() || m < argonMem || t < argonTime || len(want) < argonKeyLen)
}

// checkPBKDF2 verifies "$pbkdf2-sha256$i=N$salt$key". Both formats always verify, so switching FIPS mode on or
// off never locks anyone out; the next sign-in rewrites the hash in the current format.
func checkPBKDF2(parts []string, pw string) (ok, rehash bool) {
	iter, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if !strings.HasPrefix(parts[2], "i=") || err != nil || iter < 1 || iter > pbkdf2MaxIter {
		return false, false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[3])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[4])
	if err1 != nil || err2 != nil || len(salt) < 16 || len(want) < 16 || len(want) > 64 {
		return false, false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false, false
	}
	ok = subtle.ConstantTimeCompare(got, want) == 1
	return ok, ok && (!useFIPSHash() || iter < pbkdf2Iter)
}

// dummyHash is verified for unknown emails so the response time does not reveal which accounts exist.
var dummyHash = argonHash("holdfast-dummy-password")

func HashPassword(pw string, minLen int) (string, error) {
	if len(pw) < minLen {
		return "", errf(http.StatusBadRequest, "password must be at least %d characters", minLen)
	}
	if len(pw) > maxPassword {
		return "", errf(http.StatusBadRequest, "password must be at most %d bytes", maxPassword)
	}
	return argonHash(pw), nil
}
