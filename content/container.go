package content

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"filippo.io/age"
)

// FormatVersion is the container format version written by Pack.
const FormatVersion = 1

// Pack refuses input beyond these caps, and Open rejects a container beyond
// them.
const (
	MaxEntrySize = 16 << 20
	MaxTotalSize = 64 << 20
	MaxEntries   = 4096
)

const maxHintLine = 4096

const manifestName = "manifest.json"

var (
	// ErrBadIdentity is the error from ParseIdentity for text that is not
	// exactly one age identity.
	ErrBadIdentity = errors.New("content: invalid identity")

	// ErrOpen is the error from Open for a container it cannot verify: no
	// identity matches, the payload is truncated or tampered, or the manifest
	// does not describe the entries. Open does not distinguish these.
	ErrOpen = errors.New("content: open failed")

	// ErrTooLarge is the error from Pack and Open for input over
	// MaxEntrySize, MaxTotalSize or MaxEntries.
	ErrTooLarge = errors.New("content: too large")

	// ErrUnsafeEntry is the error from Pack for an entry it refuses to pack.
	ErrUnsafeEntry = errors.New("content: unsafe entry")
)

// Manifest is the manifest.json entry of a container. Entries lists every
// content entry in ascending name order.
type Manifest struct {
	Format  int             `json:"format"`
	Tree    [32]byte        `json:"tree"`
	Entries []ManifestEntry `json:"entries"`
}

// ManifestEntry is one content entry of a Manifest.
type ManifestEntry struct {
	Name   Key      `json:"name"`
	SHA256 [32]byte `json:"sha256"`
}

// ParseIdentity parses text as exactly one age identity, in the format of an
// identities file. Its error never carries text.
func ParseIdentity(text string) (age.Identity, error) {
	ids, err := age.ParseIdentities(strings.NewReader(text))
	if err != nil || len(ids) != 1 {
		return nil, ErrBadIdentity
	}
	return ids[0], nil
}

// Pack writes the container for dir to out and returns its Info. It packs
// the top-level entries of dir named in allowlist, walking a directory
// recursively, and skips a name the tree lacks.
//
// Every refusal happens before out is touched: a symlink, a hard link, a
// file that is not regular, an allowlist entry that is absolute or climbs
// out with "..", a name reached twice, a file called manifest.json, or input
// over the caps. The plaintext stays in memory, and out is the only file
// Pack writes.
//
// An ErrUnsafeEntry names the entry it refused, a path in the tree being
// packed.
func Pack(dir string, allowlist []string, out string, recipients ...age.Recipient) (Info, error) {
	files, err := collect(dir, allowlist)
	if err != nil {
		return Info{}, err
	}
	m := Manifest{Format: FormatVersion}
	for _, f := range files {
		m.Entries = append(m.Entries, ManifestEntry{Name: f.name, SHA256: f.sum})
	}
	m.Tree = treeHash(m.Entries)
	manifest, err := json.Marshal(m)
	if err != nil {
		return Info{}, err
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# subconvergo-content v%d recipient=%s tree=%s\n",
		FormatVersion, fingerprints(recipients), hex.EncodeToString(m.Tree[:]))
	w, err := age.Encrypt(&buf, recipients...)
	if err != nil {
		return Info{}, err
	}
	tw := tar.NewWriter(w)
	if err := writeTarEntry(tw, manifestName, manifest); err != nil {
		return Info{}, err
	}
	for _, f := range files {
		if err := writeTarEntry(tw, string(f.name), f.data); err != nil {
			return Info{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return Info{}, err
	}
	if err := w.Close(); err != nil {
		return Info{}, err
	}
	if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil {
		return Info{}, err
	}
	return Info{Format: FormatVersion, Tree: m.Tree, Entries: len(files)}, nil
}

type packedFile struct {
	name Key
	data []byte
	sum  [32]byte
}

func collect(dir string, allowlist []string) ([]packedFile, error) {
	var files []packedFile
	seen := make(map[Key]bool)
	var total int
	for _, top := range allowlist {
		if _, err := ParseKey(filepath.ToSlash(top)); err != nil {
			return nil, fmt.Errorf("%w: allowlist entry %q", ErrUnsafeEntry, top)
		}
		root := filepath.Join(dir, filepath.FromSlash(top))
		if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return fmt.Errorf("walk %s: %w", p, err)
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			name := filepath.ToSlash(rel)
			k, err := ParseKey(name)
			if err != nil || string(k) != name || k == manifestName {
				return fmt.Errorf("%w: %q is not an entry name", ErrUnsafeEntry, name)
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("%w: %q is not a regular file", ErrUnsafeEntry, name)
			}
			if seen[k] {
				return fmt.Errorf("%w: %q is reached twice", ErrUnsafeEntry, name)
			}
			if len(files) == MaxEntries {
				return ErrTooLarge
			}
			data, err := readPackedFile(p, name)
			if err != nil {
				return err
			}
			seen[k] = true
			total += len(data)
			if total > MaxTotalSize {
				return fmt.Errorf("%w: %q pushes the plaintext past %d bytes", ErrTooLarge, name, MaxTotalSize)
			}
			files = append(files, packedFile{name: k, data: data, sum: sha256.Sum256(data)})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(files, func(a, b packedFile) int { return strings.Compare(string(a.name), string(b.name)) })
	return files, nil
}

func readPackedFile(p, name string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", p, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrUnsafeEntry, name)
	}
	links, err := nlink(info)
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %v", ErrUnsafeEntry, name, err)
	}
	if links > 1 {
		return nil, fmt.Errorf("%w: %q is a hard link", ErrUnsafeEntry, name)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxEntrySize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxEntrySize {
		return nil, fmt.Errorf("%w: %q is over %d bytes", ErrTooLarge, name, MaxEntrySize)
	}
	return data, nil
}

func writeTarEntry(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func fingerprints(recipients []age.Recipient) string {
	fp := make([]string, len(recipients))
	for i, r := range recipients {
		text, ok := r.(interface{ String() string })
		if !ok {
			fp[i] = "unknown"
			continue
		}
		sum := sha256.Sum256([]byte(text.String()))
		fp[i] = hex.EncodeToString(sum[:])
	}
	return strings.Join(fp, ",")
}

func treeHash(entries []ManifestEntry) [32]byte {
	h := sha256.New()
	var length [4]byte
	for _, e := range entries {
		binary.BigEndian.PutUint32(length[:], uint32(len(e.Name)))
		h.Write(length[:])
		h.Write([]byte(e.Name))
		h.Write(e.SHA256[:])
	}
	var tree [32]byte
	h.Sum(tree[:0])
	return tree
}

// Open opens the container in r with ids and returns its Snapshot. It reads
// the payload to EOF before parsing anything, then checks the manifest
// against the entries, so the Snapshot is complete and verified or Open
// fails with a nil Snapshot.
//
// ErrOpen covers a wrong identity, a truncated or tampered payload, and a
// manifest that does not describe the entries, without telling them apart.
// ErrTooLarge covers a container over the caps. No error from Open carries
// key material, plaintext, or an entry name.
func Open(r io.Reader, ids ...age.Identity) (*Snapshot, error) {
	plain, err := decrypt(r, ids)
	if err != nil {
		return nil, err
	}
	m, files, err := readTar(plain)
	if err != nil {
		return nil, err
	}
	for _, e := range m.Entries {
		data, ok := files[e.Name]
		if !ok || sha256.Sum256(data) != e.SHA256 {
			return nil, ErrOpen
		}
	}
	if treeHash(m.Entries) != m.Tree {
		return nil, ErrOpen
	}
	return &Snapshot{files: files, Info: Info{Format: m.Format, Tree: m.Tree, Entries: len(files)}}, nil
}

func decrypt(r io.Reader, ids []age.Identity) ([]byte, error) {
	br := bufio.NewReaderSize(r, maxHintLine+1)
	hint, _ := br.Peek(maxHintLine + 1)
	end := bytes.IndexByte(hint, '\n')
	if end < 0 {
		return nil, ErrOpen
	}
	br.Discard(end + 1)

	dr, err := age.Decrypt(br, ids...)
	if err != nil {
		return nil, ErrOpen
	}
	plain, err := io.ReadAll(io.LimitReader(dr, MaxTotalSize+1))
	if err != nil {
		return nil, ErrOpen
	}
	if len(plain) > MaxTotalSize {
		return nil, ErrTooLarge
	}
	return plain, nil
}

func readTar(plain []byte) (Manifest, map[Key][]byte, error) {
	tr := tar.NewReader(bytes.NewReader(plain))
	h, err := tr.Next()
	if err != nil || h.Typeflag != tar.TypeReg || h.Name != manifestName {
		return Manifest{}, nil, ErrOpen
	}
	raw, err := readTarEntry(tr, h)
	if err != nil {
		return Manifest{}, nil, err
	}
	m, err := parseManifest(raw)
	if err != nil {
		return Manifest{}, nil, err
	}

	files := make(map[Key][]byte, len(m.Entries))
	for {
		h, err = tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || h.Typeflag != tar.TypeReg {
			return Manifest{}, nil, ErrOpen
		}
		k, err := ParseKey(h.Name)
		if err != nil || string(k) != h.Name {
			return Manifest{}, nil, ErrOpen
		}
		if _, dup := files[k]; dup {
			return Manifest{}, nil, ErrOpen
		}
		if len(files) == MaxEntries {
			return Manifest{}, nil, ErrTooLarge
		}
		data, err := readTarEntry(tr, h)
		if err != nil {
			return Manifest{}, nil, err
		}
		files[k] = data
	}
	if len(files) != len(m.Entries) {
		return Manifest{}, nil, ErrOpen
	}
	return m, files, nil
}

func readTarEntry(tr *tar.Reader, h *tar.Header) ([]byte, error) {
	if h.Size > MaxEntrySize {
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(tr)
	if err != nil {
		return nil, ErrOpen
	}
	return data, nil
}

func parseManifest(data []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, ErrOpen
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return m, ErrOpen
	}
	if m.Format != FormatVersion {
		return m, ErrOpen
	}
	if len(m.Entries) > MaxEntries {
		return m, ErrTooLarge
	}
	for i, e := range m.Entries {
		k, err := ParseKey(string(e.Name))
		outOfOrder := i > 0 && e.Name <= m.Entries[i-1].Name
		if err != nil || k != e.Name || k == manifestName || outOfOrder {
			return m, ErrOpen
		}
	}
	return m, nil
}
