package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/licenguard/server/internal/domain"
)

// ComputeFactorHash produces a salted factor hash matching the C# SDK implementation:
// "sha256:" + lowercaseHex(HMAC-SHA256(key=productCode+":"+factorName, msg=normalizedValue))
func ComputeFactorHash(productCode, factorName, rawValue string) string {
	normalized := strings.TrimSpace(strings.ToUpper(rawValue))
	mac := hmac.New(sha256.New, []byte(productCode+":"+factorName))
	mac.Write([]byte(normalized))
	return "sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// ComputeDeviceAnchorHash creates a deterministic anchor hash representing the device's primary identity.
func ComputeDeviceAnchorHash(env string, f domain.FingerprintFactors) string {
	macJoined := ""
	if len(f.MACSet) > 0 {
		macJoined = f.MACSet[0]
	}
	parts := []string{
		strings.ToUpper(strings.TrimSpace(env)),
		f.BoardUUID,
		f.DiskSerial,
		f.CPUSig,
		f.VMUUID,
		f.MachineID,
		macJoined,
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return "fp:" + hex.EncodeToString(sum[:])
}

// MatchFingerprintScore computes the weighted similarity score (0..100) between expected and actual factors.
func MatchFingerprintScore(env string, expected, actual domain.FingerprintFactors) int {
	e := strings.ToUpper(strings.TrimSpace(env))
	if e == "" {
		e = domain.EnvPhysical
	}

	switch e {
	case domain.EnvContainer:
		if expected.MachineID != "" && expected.MachineID == actual.MachineID {
			return 100
		}
		if expected.BoardUUID != "" && expected.BoardUUID == actual.BoardUUID {
			return 100
		}
		return 0

	case domain.EnvVM:
		score := 0
		if expected.VMUUID != "" && expected.VMUUID == actual.VMUUID {
			score += 60
		} else if expected.BoardUUID != "" && expected.BoardUUID == actual.BoardUUID {
			score += 60
		}
		if expected.DiskSerial != "" && expected.DiskSerial == actual.DiskSerial {
			score += 20
		}
		if expected.CPUSig != "" && expected.CPUSig == actual.CPUSig {
			score += 20
		}
		return score

	default: // PHYSICAL
		score := 0
		if expected.BoardUUID != "" && expected.BoardUUID == actual.BoardUUID {
			score += 35
		}
		if expected.DiskSerial != "" && expected.DiskSerial == actual.DiskSerial {
			score += 25
		}
		if expected.CPUSig != "" && expected.CPUSig == actual.CPUSig {
			score += 20
		}
		if hasIntersection(expected.MACSet, actual.MACSet) {
			score += 20
		}
		return score
	}
}

func hasIntersection(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(a))
	for _, v := range a {
		if v != "" {
			set[v] = struct{}{}
		}
	}
	for _, v := range b {
		if _, ok := set[v]; ok {
			return true
		}
	}
	return false
}
