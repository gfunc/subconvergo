package content

import (
	"bytes"
	"errors"
	"testing"

	"gopkg.in/ini.v1"
)

func TestParseKey(t *testing.T) {
	for _, s := range []string{"", ".", "..", "../x", "a/../b", "a/../../b", "/etc/passwd", "a/\x00b"} {
		if k, err := ParseKey(s); !errors.Is(err, ErrInvalidKey) || k != "" {
			t.Errorf("ParseKey(%q) = %q, %v; want ErrInvalidKey", s, k, err)
		}
	}
	for in, want := range map[string]string{
		"pref.toml":         "pref.toml",
		"./profiles//a.ini": "profiles/a.ini",
		"base/config/a.tpl": "base/config/a.tpl",
	} {
		if k, err := ParseKey(in); err != nil || k != Key(want) {
			t.Errorf("ParseKey(%q) = %q, %v; want %q", in, k, err, want)
		}
	}
}

func TestResolveUnder(t *testing.T) {
	for _, target := range []string{"", ".", "/etc/passwd", "../x", "a/../b", "a/../../b"} {
		if k, err := ResolveUnder(target, "base"); !errors.Is(err, ErrInvalidKey) || k != "" {
			t.Errorf("ResolveUnder(%q, \"base\") = %q, %v; want ErrInvalidKey", target, k, err)
		}
	}
	if k, err := ResolveUnder("resources/x.yaml", ""); err != nil || k != "resources/x.yaml" {
		t.Errorf("ResolveUnder with the empty root = %q, %v; want resources/x.yaml", k, err)
	}
	if k, err := ResolveUnder("snippets/a.toml", "base"); err != nil || k != "base/snippets/a.toml" {
		t.Errorf("ResolveUnder(\"snippets/a.toml\", \"base\") = %q, %v", k, err)
	}
	for _, root := range []Key{".", "..", "/abs", "a/../b"} {
		if _, err := ResolveUnder("x", root); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("ResolveUnder(\"x\", %q) accepted the root", root)
		}
	}
}

func TestSnapshot(t *testing.T) {
	stored := []byte("x")
	s := NewSnapshot(map[Key][]byte{"pref.toml": stored})

	if !s.Exists("pref.toml") || s.Exists("nope") || s.Exists("") {
		t.Error("Exists is wrong")
	}
	if got, err := s.Read("pref.toml"); err != nil || !bytes.Equal(got, stored) {
		t.Errorf("Read = %q, %v; want %q", got, err, stored)
	}
	if got, err := s.Read("nope"); !errors.Is(err, ErrNotFound) || got != nil {
		t.Errorf("Read of a missing key = %q, %v; want ErrNotFound", got, err)
	}
	if s.Info.Entries != 1 {
		t.Errorf("Info.Entries = %d, want 1", s.Info.Entries)
	}
}

func TestLoadINI(t *testing.T) {
	data := []byte("[Profile]\nurl=a#b\n")

	f, err := LoadINI(ini.LoadOptions{IgnoreInlineComment: true}, data)
	if err != nil || f.Section("Profile").Key("url").String() != "a#b" {
		t.Errorf("IgnoreInlineComment on bytes: %v", err)
	}
	f, err = LoadINI(ini.LoadOptions{}, data)
	if err != nil || f.Section("Profile").Key("url").String() != "a" {
		t.Errorf("default options on bytes: %v", err)
	}
}

func TestDecodeTOML(t *testing.T) {
	var v struct {
		Common struct {
			Token string `toml:"api_access_token"`
		} `toml:"common"`
	}
	if err := DecodeTOML([]byte("[common]\napi_access_token = \"x\"\n"), &v); err != nil || v.Common.Token != "x" {
		t.Errorf("DecodeTOML on bytes: %v, token %q", err, v.Common.Token)
	}
	if err := DecodeTOML([]byte("common = ["), &v); err == nil {
		t.Error("DecodeTOML accepted malformed input")
	}
}
