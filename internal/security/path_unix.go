//go:build linux || darwin

package security

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func trustedOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid()))
}

// CheckEndpoint checks an explicit, administrator-selected socket before
// dialing it. Its service account may own protected parent directories.
// No additional owner is trusted for policy, database or server paths.
func CheckEndpoint(path string) error {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return errors.New("security: control socket requires a clean absolute path")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return errors.New("security: control socket unavailable")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("security: unknown socket owner")
	}
	return checkParents(filepath.Dir(path), true, false, 0, func(dir os.FileInfo) bool {
		stat, ok := dir.Sys().(*syscall.Stat_t)
		return ok && (stat.Uid == owner.Uid || trustedOwner(dir))
	})
}

// ProtectedParent checks each ancestor that can replace a control socket,
// policy, or database. A system sticky directory can contain a protected child.
func ProtectedParent(path string) error {
	return validateParent(path, false)
}

func validateParent(path string, creating bool) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("security: resolve path: %w", err)
	}
	return checkParents(filepath.Dir(path), true, creating, 0, trustedOwner)
}

func checkParents(dir string, leaf, creating bool, links int, trusted func(os.FileInfo) bool) error {
	if links > 40 {
		return errors.New("security: excessive symbolic links")
	}
	for {
		info, err := os.Lstat(dir)
		switch {
		case creating && errors.Is(err, fs.ErrNotExist): // Only while provisioning the database directory.
		case err != nil:
			return fmt.Errorf("security: inspect path: %w", err)
		case !trusted(info):
			return errors.New("security: untrusted directory owner")
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(dir)
			if err != nil {
				return fmt.Errorf("security: resolve link: %w", err)
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(dir), target)
			}
			if err = checkParents(target, leaf, creating, links+1, trusted); err != nil {
				return err
			}
		case !info.IsDir() || info.Mode().Perm()&0o022 != 0 && (leaf || info.Mode()&os.ModeSticky == 0):
			return errors.New("security: path requires a protected directory")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir, leaf = parent, false
	}
}
