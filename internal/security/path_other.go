//go:build !linux && !darwin

package security

import (
	"errors"
	"os"
)

func trustedOwner(_ os.FileInfo) bool { return false }

// ProtectedParent rejects platforms without managed local peer credentials.
func ProtectedParent(_ string) error {
	return errors.New("security: managed mode requires Linux or macOS")
}

func validateParent(path string, _ bool) error { return ProtectedParent(path) }

// CheckEndpoint rejects platforms without managed local peer credentials.
func CheckEndpoint(path string) error { return ProtectedParent(path) }
