package security

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"go.yaml.in/yaml/v3"
)

const maxPolicySize = 1 << 20

type policyCache struct {
	mu     sync.Mutex
	digest [sha256.Size]byte
	policy *Policy
	err    error
}

// LoadPolicy reads one strict YAML document from a trusted deployment file.
func LoadPolicy(path string) (*Policy, error) {
	body, err := readPolicy(path)
	if err != nil {
		return nil, err
	}
	return compilePolicy(body)
}

// LoadPolicy rechecks the file and its exact bytes at every authorization
// boundary. The store shares a single immutable compiled generation across
// HTTP requests, the independent management listener and execution callbacks.
func (s *Store) LoadPolicy(path string) (*Policy, error) {
	body, err := readPolicy(path)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	c := &s.policies
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.digest != digest || (c.policy == nil && c.err == nil) {
		c.policy, c.err = compilePolicy(body)
		c.digest = digest
	}
	return c.policy, c.err
}

func trustedPolicy(info os.FileInfo) bool {
	return trustedOwner(info) && info.Mode().IsRegular() && info.Mode().Perm()&0o022 == 0 && info.Size() >= 0 && info.Size() <= maxPolicySize
}

// ReadPrivateConfig reads a bounded credential-bearing configuration with
// the same identity and parent checks as the managed access policy.
func ReadPrivateConfig(path string) ([]byte, error) {
	if err := CheckPrivateFile(path); err != nil {
		return nil, err
	}
	return readChecked(path, func(info os.FileInfo) bool { return trustedPolicy(info) && info.Mode().Perm()&0o077 == 0 })
}

func readPolicy(path string) ([]byte, error) {
	return readChecked(path, trustedPolicy)
}

func readChecked(path string, trusted func(os.FileInfo) bool) ([]byte, error) {
	if err := ProtectedParent(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("security: stat policy: %w", err)
	}
	if !trusted(info) {
		return nil, errors.New("security: unsafe policy file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("security: open policy: %w", err)
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || !trusted(current) {
		return nil, errors.New("security: policy changed while opening")
	}
	// The extra byte detects concurrent growth. The declared size is bounded
	// before allocation so large policies do not allocate repeated growth buffers.
	body := make([]byte, int(current.Size())+1)
	n, err := io.ReadFull(f, body)
	if !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) || n != len(body)-1 {
		return nil, errors.New("security: policy changed while reading")
	}
	final, err := os.Lstat(path)
	if err != nil || !os.SameFile(current, final) || !trusted(final) || current.Size() != final.Size() || !current.ModTime().Equal(final.ModTime()) {
		return nil, errors.New("security: policy changed while reading")
	}
	return body[:n], nil
}

func compilePolicy(body []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(body))
	dec.KnownFields(true)
	p := &Policy{digest: fmt.Sprintf("%x", sha256.Sum256(body)), access: make(map[string]CatalogAccess)}
	if err := dec.Decode(&p.rules); err != nil {
		return nil, fmt.Errorf("security: decode policy: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("security: expected one policy document")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}
