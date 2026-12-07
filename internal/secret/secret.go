// Package secret stores the headscale API key outside of hsadmin's
// files: in the operating system's keyring (Windows Credential Manager,
// macOS Keychain, Secret Service on Linux).
package secret

import (
	"errors"
	"fmt"
	"sync"

	"github.com/zalando/go-keyring"
)

// ErrNotFound means no API key is stored for the given server.
var ErrNotFound = errors.New("no API key stored")

// ErrReadOnly means the store cannot save keys (e.g. a key from the environment).
var ErrReadOnly = errors.New("API key store is read-only")

// Store keeps one API key per headscale server URL.
type Store interface {
	Get(server string) (string, error)
	Set(server, key string) error
	Delete(server string) error
	// Describe names the store for the user, e.g. "Windows Credential Manager".
	Describe() string
}

const service = "hsadmin"

// Keyring is the OS keyring.
type Keyring struct{}

func (Keyring) Get(server string) (string, error) {
	key, err := keyring.Get(service, server)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read API key from the OS keyring: %w", err)
	}
	return key, nil
}

func (Keyring) Set(server, key string) error {
	if err := keyring.Set(service, server, key); err != nil {
		return fmt.Errorf("store API key in the OS keyring: %w", err)
	}
	return nil
}

func (Keyring) Delete(server string) error {
	err := keyring.Delete(service, server)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("delete API key from the OS keyring: %w", err)
	}
	return nil
}

func (Keyring) Describe() string { return keyringName }

// Env is a read-only key taken from the HSADMIN_API_KEY environment
// variable, for machines without a keyring and for tests.
type Env struct{ Key string }

func (e Env) Get(string) (string, error) {
	if e.Key == "" {
		return "", ErrNotFound
	}
	return e.Key, nil
}
func (Env) Set(string, string) error { return ErrReadOnly }
func (Env) Delete(string) error      { return ErrReadOnly }
func (Env) Describe() string         { return "the HSADMIN_API_KEY environment variable" }

// Memory keeps keys in memory only. Used by tests.
type Memory struct {
	mu   sync.Mutex
	keys map[string]string
}

func (m *Memory) Get(server string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if k, ok := m.keys[server]; ok {
		return k, nil
	}
	return "", ErrNotFound
}

func (m *Memory) Set(server, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys == nil {
		m.keys = map[string]string{}
	}
	m.keys[server] = key
	return nil
}

func (m *Memory) Delete(server string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.keys, server)
	return nil
}

func (*Memory) Describe() string { return "memory" }
