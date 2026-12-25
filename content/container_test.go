package content

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
)

// age authenticates the payload in chunks of this many plaintext bytes and
// releases a chunk only once it is complete. TestOpen_ReadsPayloadToEOF
// depends on the boundary.
const ageChunk = 64 * 1024

const manifestJSON = "manifest.json"

var allowlist = []string{
	"pref.toml", "pref.yml", "pref.yaml", "pref.ini", "pref.example.toml",
	"profiles", "resources", "rules", "snippets", "base",
}

var fixture = map[string]string{
	"pref.toml":                "[common]\napi_access_token = \"fixture-token\"\n",
	"pref.example.toml":        "[common]\n",
	"profiles/office.ini":      "[Profile]\nurl = file://resources/office.yaml\n",
	"resources/office.yaml":    "proxies:\n  - name: a\n    type: ss\n",
	"resources/add.yaml":       "proxies: []\n",
	"rules/direct.list":        "DOMAIN,example.com\n",
	"snippets/groups.toml":     "[groups]\n",
	"base/config/template.tpl": "mixed-port: 7890\n",
	"cache/x":                  "must not be packed\n",
	"notes.txt":                "must not be packed\n",
}

func isPacked(name string) bool {
	top, _, _ := strings.Cut(name, "/")
	return slices.Contains(allowlist, top)
}

func testIdentity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func recipient(t *testing.T, id *age.HybridIdentity) []age.Recipient {
	t.Helper()
	recs, err := age.ParsePostQuantumRecipients(strings.NewReader(id.Recipient().String() + "\n"))
	if err != nil || len(recs) != 1 {
		t.Fatalf("parse recipient: %v, %d parsed", err, len(recs))
	}
	return recs
}

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func packTo(t *testing.T, dir string, allow []string, id *age.HybridIdentity) ([]byte, Info) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "content.age")
	info, err := Pack(dir, allow, out, recipient(t, id)...)
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	ct, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return ct, info
}

func packFixture(t *testing.T, id *age.HybridIdentity) ([]byte, Info) {
	t.Helper()
	dir := t.TempDir()
	writeTree(t, dir, fixture)
	return packTo(t, dir, allowlist, id)
}

func refused(t *testing.T, tree string, allow []string, id *age.HybridIdentity, want error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "content.age")
	if _, err := Pack(tree, allow, out, recipient(t, id)...); !errors.Is(err, want) {
		t.Errorf("Pack = %v; want %v", err, want)
	}
	if _, err := os.Lstat(out); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Pack left an output file behind (stat error %v)", err)
	}
}

func mustOpen(t *testing.T, ct []byte, ids ...age.Identity) *Snapshot {
	t.Helper()
	s, err := Open(bytes.NewReader(ct), ids...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if s == nil {
		t.Fatal("Open returned a nil Snapshot with no error")
	}
	return s
}

func plaintextOf(t *testing.T, ct []byte, id age.Identity) []byte {
	t.Helper()
	_, rest, _ := bytes.Cut(ct, []byte("\n"))
	r, err := age.Decrypt(bytes.NewReader(rest), id)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func seal(t *testing.T, hint string, plaintext []byte, id *age.HybridIdentity) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(hint + "\n")
	w, err := age.Encrypt(&buf, recipient(t, id)...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type tarEntry struct {
	name     string
	data     []byte
	typeflag byte
}

func file(name string, data []byte) tarEntry {
	return tarEntry{name: name, data: data, typeflag: tar.TypeReg}
}

func documentedTree(entries []ManifestEntry) [32]byte {
	h := sha256.New()
	for _, e := range entries {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(e.Name)))
		h.Write(n[:])
		h.Write([]byte(e.Name))
		h.Write(e.SHA256[:])
	}
	var tree [32]byte
	h.Sum(tree[:0])
	return tree
}

func honestManifest(entries ...tarEntry) *Manifest {
	m := &Manifest{Format: FormatVersion}
	for _, e := range entries {
		m.Entries = append(m.Entries, ManifestEntry{Name: Key(e.name), SHA256: sha256.Sum256(e.data)})
	}
	slices.SortFunc(m.Entries, func(a, b ManifestEntry) int { return strings.Compare(string(a.Name), string(b.Name)) })
	m.Tree = documentedTree(m.Entries)
	return m
}

func manifestTarEntry(t *testing.T, m *Manifest) tarEntry {
	t.Helper()
	mj, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return file(manifestJSON, mj)
}

func containerOf(t *testing.T, entries []tarEntry, id *age.HybridIdentity) []byte {
	t.Helper()
	var plain bytes.Buffer
	tw := tar.NewWriter(&plain)
	for _, e := range entries {
		hdr := &tar.Header{Typeflag: e.typeflag, Name: e.name, Mode: 0o644, Size: int64(len(e.data))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return seal(t, "# subconvergo-content v1 recipient=x tree=y", plain.Bytes(), id)
}

func TestPackOpen_RoundTrip(t *testing.T) {
	id := testIdentity(t)
	ct, info := packFixture(t, id)

	ident, err := ParseIdentity(id.String() + "\n")
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	s := mustOpen(t, ct, ident)

	if s.Info != info {
		t.Errorf("Info after Open = %+v; want %+v, what Pack returned", s.Info, info)
	}
	if s.Info.Format != FormatVersion || s.Info.Tree == ([32]byte{}) {
		t.Errorf("Info = %+v; want format %d and a non-zero tree hash", s.Info, FormatVersion)
	}
	var packed int
	for _, name := range slices.Sorted(maps.Keys(fixture)) {
		if !isPacked(name) {
			continue
		}
		packed++
		if !s.Exists(Key(name)) {
			t.Errorf("Exists(%q) is false", name)
		}
		got, err := s.Read(Key(name))
		if err != nil || !bytes.Equal(got, []byte(fixture[name])) {
			t.Errorf("Read(%q) differs from the file: %v", name, err)
		}
	}
	if s.Info.Entries != packed {
		t.Errorf("Entries = %d, want %d", s.Info.Entries, packed)
	}
}

func TestPack_WalksOnlyTheAllowlist(t *testing.T) {
	id := testIdentity(t)
	ct, _ := packFixture(t, id)
	s := mustOpen(t, ct, id)

	for _, name := range []string{"cache/x", "notes.txt"} {
		if s.Exists(Key(name)) {
			t.Errorf("%s was packed", name)
		}
		if got, err := s.Read(Key(name)); !errors.Is(err, ErrNotFound) || got != nil {
			t.Errorf("Read(%q) = %q, %v; want ErrNotFound", name, got, err)
		}
	}
	for _, name := range []string{"pref.yml", "pref.yaml", "pref.ini"} {
		if s.Exists(Key(name)) {
			t.Errorf("%s was packed although the tree lacks it", name)
		}
	}
	if bytes.Contains(ct, []byte("fixture-token")) || bytes.Contains(ct, []byte("must not be packed")) {
		t.Error("the container holds plaintext")
	}
}

func TestTreeHash_MatchesTheDocumentedEncoding(t *testing.T) {
	id := testIdentity(t)
	ct, info := packFixture(t, id)

	var entries []ManifestEntry
	for _, name := range slices.Sorted(maps.Keys(fixture)) {
		if isPacked(name) {
			entries = append(entries, ManifestEntry{Name: Key(name), SHA256: sha256.Sum256([]byte(fixture[name]))})
		}
	}
	if want := documentedTree(entries); info.Tree != want {
		t.Errorf("Tree = %x, want %x", info.Tree, want)
	}

	hint, _, _ := bytes.Cut(ct, []byte("\n"))
	want := fmt.Sprintf("# subconvergo-content v%d recipient=%x tree=%x",
		FormatVersion, sha256.Sum256([]byte(id.Recipient().String())), info.Tree)
	if string(hint) != want {
		t.Errorf("hint line = %q, want %q", hint, want)
	}
}

func TestPack_IsDeterministic(t *testing.T) {
	id := testIdentity(t)
	ct1, info1 := packFixture(t, id)
	ct2, info2 := packFixture(t, id)

	if info1 != info2 {
		t.Errorf("Info differs between two packs: %+v and %+v", info1, info2)
	}
	if p1, p2 := plaintextOf(t, ct1, id), plaintextOf(t, ct2, id); !bytes.Equal(p1, p2) {
		t.Error("the tar bytes differ between two packs")
	}
}

func TestParseIdentity(t *testing.T) {
	id := testIdentity(t)
	for _, c := range []struct{ label, text string }{
		{"empty", ""},
		{"not a key", "not a key"},
		{"truncated key", "AGE-SECRET-KEY-PQ-1GARBAGE"},
		{"two keys", id.String() + "\n" + id.String()},
	} {
		got, err := ParseIdentity(c.text)
		if !errors.Is(err, ErrBadIdentity) || got != nil {
			t.Errorf("%s: ParseIdentity = %v, %v; want ErrBadIdentity", c.label, got, err)
		}
		if err != nil && strings.Contains(err.Error(), "AGE-SECRET") {
			t.Errorf("%s: the error text holds the identity", c.label)
		}
	}

	ident, err := ParseIdentity("# the service key\n" + id.String() + "\n")
	if err != nil {
		t.Fatalf("ParseIdentity of an identities file: %v", err)
	}
	ct, _ := packFixture(t, id)
	mustOpen(t, ct, ident)
}

func TestOpen_RejectsWrongIdentity(t *testing.T) {
	ct, _ := packFixture(t, testIdentity(t))

	for _, c := range []struct {
		label string
		ids   []age.Identity
	}{
		{"another identity", []age.Identity{testIdentity(t)}},
		{"no identity", nil},
	} {
		s, err := Open(bytes.NewReader(ct), c.ids...)
		if !errors.Is(err, ErrOpen) || s != nil {
			t.Errorf("%s: Open = %v, %v; want ErrOpen and nil", c.label, s, err)
		}
	}
}

func TestOpen_RejectsTruncatedCiphertext(t *testing.T) {
	id := testIdentity(t)
	ct, _ := packFixture(t, id)

	s, err := Open(bytes.NewReader(ct[:len(ct)-8]), id)
	if !errors.Is(err, ErrOpen) || s != nil {
		t.Fatalf("Open = %v, %v; want ErrOpen and nil", s, err)
	}
}

func TestOpen_RejectsTruncatedTar(t *testing.T) {
	id := testIdentity(t)
	ct, _ := packFixture(t, id)
	plain := plaintextOf(t, ct, id)

	cut := seal(t, "# subconvergo-content v1 recipient=x tree=y", plain[:len(plain)-1536], id)
	s, err := Open(bytes.NewReader(cut), id)
	if !errors.Is(err, ErrOpen) || s != nil {
		t.Fatalf("Open = %v, %v; want ErrOpen and nil", s, err)
	}
}

func TestOpen_ReadsPayloadToEOF(t *testing.T) {
	id := testIdentity(t)
	ct, info := packFixture(t, id)
	plain := plaintextOf(t, ct, id)
	if len(plain) > 2*ageChunk {
		t.Fatalf("the fixture tar is %d bytes; the test needs it under %d", len(plain), 2*ageChunk)
	}

	padded := make([]byte, 2*ageChunk+512)
	copy(padded, plain)
	sealed := seal(t, "# subconvergo-content v1 recipient=x tree=y", padded, id)

	s, err := Open(bytes.NewReader(sealed[:len(sealed)-8]), id)
	if !errors.Is(err, ErrOpen) || s != nil {
		t.Fatalf("Open = %v, %v; want ErrOpen and nil", s, err)
	}
	if got := mustOpen(t, sealed, id).Info; got != info {
		t.Fatalf("the untruncated padded container opens as %+v; want %+v", got, info)
	}
}

func TestOpen_RejectsTamperedCiphertext(t *testing.T) {
	id := testIdentity(t)
	ct, _ := packFixture(t, id)
	hintEnd := bytes.IndexByte(ct, '\n') + 1

	for _, off := range []int{len(ct) - 1, len(ct) - 17, hintEnd + 20} {
		bad := bytes.Clone(ct)
		bad[off] ^= 0x01
		s, err := Open(bytes.NewReader(bad), id)
		if !errors.Is(err, ErrOpen) || s != nil {
			t.Errorf("byte %d flipped: Open = %v, %v; want ErrOpen and nil", off, s, err)
		}
	}
}

func TestOpen_RejectsRewrittenPlaintext(t *testing.T) {
	id := testIdentity(t)
	ct, _ := packFixture(t, id)
	plain := plaintextOf(t, ct, id)

	i := bytes.Index(plain, []byte(fixture["profiles/office.ini"]))
	if i < 0 {
		t.Fatal("profiles/office.ini is not in the tar")
	}
	plain[i] ^= 0x01
	hint, _, _ := bytes.Cut(ct, []byte("\n"))
	rewritten := seal(t, string(hint), plain, id)

	s, err := Open(bytes.NewReader(rewritten), id)
	if !errors.Is(err, ErrOpen) || s != nil {
		t.Fatalf("Open = %v, %v; want ErrOpen and nil", s, err)
	}
}

func TestOpen_IgnoresHintLine(t *testing.T) {
	id := testIdentity(t)
	ct, info := packFixture(t, id)
	_, rest, _ := bytes.Cut(ct, []byte("\n"))

	lying := append([]byte("# subconvergo-content v99 recipient=deadbeef tree=0000\n"), rest...)
	if got := mustOpen(t, lying, id).Info; got != info {
		t.Errorf("Info = %+v; want %+v from the manifest", got, info)
	}

	long := seal(t, strings.Repeat("x", 1<<20), plaintextOf(t, ct, id), id)
	if s, err := Open(bytes.NewReader(long), id); !errors.Is(err, ErrOpen) || s != nil {
		t.Errorf("overlong hint line: Open = %v, %v; want ErrOpen and nil", s, err)
	}
}

func TestOpen_RejectsManifestNotDescribingTheEntries(t *testing.T) {
	id := testIdentity(t)
	pref := file("pref.toml", []byte("a = 1\n"))
	profile := file("profiles/x.ini", []byte("[Profile]\n"))
	manifest := manifestTarEntry(t, honestManifest(pref, profile))

	changed := honestManifest(pref, profile)
	changed.Entries[1].SHA256[0] ^= 0x01
	wrongTree := honestManifest(pref, profile)
	wrongTree.Tree[0] ^= 0x01
	future := honestManifest(pref, profile)
	future.Format = FormatVersion + 1
	unsorted := honestManifest(pref, profile)
	slices.Reverse(unsorted.Entries)
	unsorted.Tree = documentedTree(unsorted.Entries)
	unknown := manifestTarEntry(t, honestManifest(pref, profile))
	unknown.data = bytes.Replace(unknown.data, []byte(`{"format":`), []byte(`{"extra":1,"format":`), 1)
	trailing := manifestTarEntry(t, honestManifest(pref, profile))
	trailing.data = append(trailing.data, []byte("{}")...)

	for name, entries := range map[string][]tarEntry{
		"digest changed in the manifest":   {manifestTarEntry(t, changed), pref, profile},
		"entry missing from the tar":       {manifest, pref},
		"entry absent from the manifest":   {manifestTarEntry(t, honestManifest(pref)), pref, profile},
		"tree does not match the entries":  {manifestTarEntry(t, wrongTree), pref, profile},
		"format from the future":           {manifestTarEntry(t, future), pref, profile},
		"entries out of order":             {manifestTarEntry(t, unsorted), pref, profile},
		"unknown manifest field":           {unknown, pref, profile},
		"data after the manifest JSON":     {trailing, pref, profile},
		"manifest is not JSON":             {file(manifestJSON, []byte("not json")), pref, profile},
		"symlink entry":                    {manifest, pref, tarEntry{name: "profiles/x.ini", typeflag: tar.TypeSymlink}},
		"manifest.json as a content entry": {manifest, pref, profile, file(manifestJSON, []byte("x"))},
		"manifest.json not first":          {pref, manifest, profile},
		"no manifest":                      {pref, profile},
		"entry name not canonical":         {manifest, file("./pref.toml", []byte("a = 1\n")), profile},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := Open(bytes.NewReader(containerOf(t, entries, id)), id)
			if !errors.Is(err, ErrOpen) || s != nil {
				t.Fatalf("Open = %v, %v; want ErrOpen and nil", s, err)
			}
		})
	}

	s := mustOpen(t, containerOf(t, []tarEntry{manifest, pref, profile}, id), id)
	if !s.Exists("pref.toml") || !s.Exists("profiles/x.ini") {
		t.Fatal("the unmodified hand-built container does not open")
	}
}

func TestOpen_RejectsContainerOverTheCaps(t *testing.T) {
	id := testIdentity(t)

	many := make([]tarEntry, MaxEntries+1)
	for i := range many {
		many[i] = file(fmt.Sprintf("profiles/%04d.ini", i), []byte("x"))
	}
	big := file("big.bin", make([]byte, MaxEntrySize+1))

	for _, c := range []struct {
		label string
		ct    []byte
	}{
		{"manifest over MaxEntries", containerOf(t, []tarEntry{manifestTarEntry(t, honestManifest(many...))}, id)},
		{"tar over MaxEntries", containerOf(t, append([]tarEntry{manifestTarEntry(t, honestManifest())}, many...), id)},
		{"entry over MaxEntrySize", containerOf(t, []tarEntry{manifestTarEntry(t, honestManifest(big)), big}, id)},
	} {
		s, err := Open(bytes.NewReader(c.ct), id)
		if !errors.Is(err, ErrTooLarge) || s != nil {
			t.Errorf("%s: Open = %v, %v; want ErrTooLarge and nil", c.label, s, err)
		}
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func TestOpen_StopsReadingAtMaxTotalSize(t *testing.T) {
	id := testIdentity(t)
	recs := recipient(t, id)
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() {
		w, err := age.Encrypt(pw, recs...)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(w, endless{}); err != nil {
			pw.CloseWithError(err)
		}
	}()
	ct := io.MultiReader(strings.NewReader("# subconvergo-content v1 recipient=x tree=y\n"), pr)

	done := make(chan error, 1)
	go func() {
		_, err := Open(ct, id)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("Open = %v; want ErrTooLarge", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("Open kept reading past MaxTotalSize")
	}
}

func newTree(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tree", "profiles")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(dir)
}

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sparse(t *testing.T, path string, size int64) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPack_RefusesUnsafeEntries(t *testing.T) {
	id := testIdentity(t)
	outside := func(t *testing.T, dir string) string {
		t.Helper()
		p := filepath.Join(filepath.Dir(dir), "outside.ini")
		put(t, p, "outside\n")
		return p
	}

	t.Run("symlink at the top level", func(t *testing.T) {
		dir := newTree(t)
		if err := os.Symlink(outside(t, dir), filepath.Join(dir, "base")); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, []string{"base"}, id, ErrUnsafeEntry)
	})
	t.Run("symlink inside a directory", func(t *testing.T) {
		dir := newTree(t)
		if err := os.Symlink(outside(t, dir), filepath.Join(dir, "profiles", "link.ini")); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, []string{"profiles"}, id, ErrUnsafeEntry)
	})
	t.Run("fifo", func(t *testing.T) {
		dir := newTree(t)
		if err := syscall.Mkfifo(filepath.Join(dir, "profiles", "pipe"), 0o644); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, []string{"profiles"}, id, ErrUnsafeEntry)
	})
	t.Run("hard link", func(t *testing.T) {
		dir := newTree(t)
		put(t, filepath.Join(dir, "profiles", "a.ini"), "a\n")
		if err := os.Link(filepath.Join(dir, "profiles", "a.ini"), filepath.Join(dir, "profiles", "b.ini")); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, []string{"profiles"}, id, ErrUnsafeEntry)
	})
	t.Run("allowlist entry with ..", func(t *testing.T) {
		dir := newTree(t)
		outside(t, dir)
		refused(t, dir, []string{"../outside.ini"}, id, ErrUnsafeEntry)
	})
	t.Run("absolute allowlist entry", func(t *testing.T) {
		dir := newTree(t)
		refused(t, dir, []string{outside(t, dir)}, id, ErrUnsafeEntry)
	})
	t.Run("duplicate after cleaning", func(t *testing.T) {
		dir := newTree(t)
		put(t, filepath.Join(dir, "profiles", "a.ini"), "a\n")
		refused(t, dir, []string{"profiles", "./profiles/"}, id, ErrUnsafeEntry)
	})
	t.Run("manifest.json", func(t *testing.T) {
		dir := newTree(t)
		put(t, filepath.Join(dir, "manifest.json"), "{}")
		refused(t, dir, []string{"manifest.json"}, id, ErrUnsafeEntry)
	})
}

func TestPack_RefusesOversizeInput(t *testing.T) {
	id := testIdentity(t)

	t.Run("entry over MaxEntrySize", func(t *testing.T) {
		dir := newTree(t)
		sparse(t, filepath.Join(dir, "profiles", "a.bin"), MaxEntrySize+1)
		refused(t, dir, []string{"profiles"}, id, ErrTooLarge)
	})
	t.Run("total over MaxTotalSize", func(t *testing.T) {
		dir := newTree(t)
		for i := 0; i < 5; i++ {
			sparse(t, filepath.Join(dir, "profiles", fmt.Sprintf("%d.bin", i)), MaxTotalSize/5+1)
		}
		refused(t, dir, []string{"profiles"}, id, ErrTooLarge)
	})
	t.Run("entries over MaxEntries", func(t *testing.T) {
		dir := newTree(t)
		for i := 0; i <= MaxEntries; i++ {
			put(t, filepath.Join(dir, "profiles", fmt.Sprintf("%04d.ini", i)), "x")
		}
		refused(t, dir, []string{"profiles"}, id, ErrTooLarge)
	})
}
