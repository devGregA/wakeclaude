package scheduler

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
)

var idRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsValidID reports whether id is a well-formed identifier produced by NewID.
// It is enforced before an id is interpolated into privileged paths and
// arguments (launchd plist paths, `rm`/`install` targets, pmset owner labels)
// so a tampered schedules.json cannot smuggle path traversal or extra tokens
// into a sudo command line.
func IsValidID(id string) bool {
	return idRe.MatchString(id)
}

func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString(b[:])
	}

	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	return formatUUID(b)
}

func formatUUID(b [16]byte) string {
	hexed := hex.EncodeToString(b[:])
	return hexed[0:8] + "-" + hexed[8:12] + "-" + hexed[12:16] + "-" + hexed[16:20] + "-" + hexed[20:32]
}
