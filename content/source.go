package content

import (
	"errors"
	"path"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/ini.v1"
)

// Key is a slash-separated path to one file, relative to the logical content
// root. The empty Key is the root itself and names no file.
type Key string

// Source is a read-only view of one generation of content.
type Source interface {
	// Read returns the bytes stored at k. The slice belongs to the Source
	// and callers must not modify it.
	Read(k Key) ([]byte, error)
	// Exists reports whether k holds a file.
	Exists(k Key) bool
}

var (
	// ErrNotFound is the error from Read for a key that holds no file.
	ErrNotFound = errors.New("content: no such key")

	// ErrInvalidKey is the error from ParseKey and ResolveUnder for input
	// that is not a Key.
	ErrInvalidKey = errors.New("content: invalid key")
)

// Info describes a verified container.
type Info struct {
	// Format is the container format version.
	Format int
	// Tree is the tree hash of the content entries.
	Tree [32]byte
	// Entries is the number of content entries.
	Entries int
}

// Snapshot is the content of one opened container. It is immutable once
// constructed.
type Snapshot struct {
	files map[Key][]byte

	// Info describes the container the Snapshot was opened from.
	Info Info
}

// NewSnapshot returns a Snapshot that serves files and takes ownership of
// the map. No container was verified for it, so Format and Tree are zero.
func NewSnapshot(files map[Key][]byte) *Snapshot {
	return &Snapshot{files: files, Info: Info{Entries: len(files)}}
}

// Read implements Source.
func (s *Snapshot) Read(k Key) ([]byte, error) {
	b, ok := s.files[k]
	if !ok {
		return nil, ErrNotFound
	}
	return b, nil
}

// Exists implements Source.
func (s *Snapshot) Exists(k Key) bool {
	_, ok := s.files[k]
	return ok
}

// ParseKey returns the Key for s. It rejects the empty string, absolute
// paths, "." and any ".." segment, and NUL. It cleans s with path.Clean.
func ParseKey(s string) (Key, error) {
	if s == "" || path.IsAbs(s) || strings.ContainsRune(s, 0) {
		return "", ErrInvalidKey
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", ErrInvalidKey
		}
	}
	c := path.Clean(s)
	if c == "." {
		return "", ErrInvalidKey
	}
	return Key(c), nil
}

// ResolveUnder returns target resolved under root. Resolution is lexical
// only: a container holds no symlinks. The empty root is the logical root.
func ResolveUnder(target string, root Key) (Key, error) {
	k, err := ParseKey(target)
	if err != nil {
		return "", err
	}
	if root == "" {
		return k, nil
	}
	r, err := ParseKey(string(root))
	if err != nil {
		return "", err
	}
	return Key(path.Join(string(r), string(k))), nil
}

// LoadINI parses the INI document in data. It takes bytes and not a path, so
// content reaches it through a Source.
func LoadINI(opts ini.LoadOptions, data []byte) (*ini.File, error) {
	return ini.LoadSources(opts, data)
}

// DecodeTOML decodes the TOML document in data into v. It takes bytes and
// not a path, so content reaches it through a Source.
func DecodeTOML(data []byte, v any) error {
	return toml.Unmarshal(data, v)
}
