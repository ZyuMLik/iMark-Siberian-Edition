package patchdemo

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDemoPatch(t *testing.T) {
	orig := []byte("abcde")
	expected := []byte("aXYde")
	p := delta{Format: 1, Size: len(orig), Source: digest(orig), Target: digest(expected), Changes: [][]json.RawMessage{{json.RawMessage("1"), json.RawMessage(`"5859"`)}}}
	out, e := p.apply(orig)
	if e != nil || !bytes.Equal(out, expected) {
		t.Fatal("wrong target", e)
	}
	guard := func(string) error { return nil }
	replace := func(r replacement) error { return os.Rename(r.src, r.dst) }
	newFile := func(t *testing.T, b []byte) string {
		path := filepath.Join(t.TempDir(), "fixture.bin")
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	verify := func(t *testing.T, path string, b []byte) {
		got, e := os.ReadFile(path)
		if e != nil || !bytes.Equal(got, b) {
			t.Fatal("wrong bytes", e)
		}
	}
	t.Run("install_restore_repeat", func(t *testing.T) {
		path := newFile(t, orig)
		if e := change(path, p, false, guard, replace); e != nil {
			t.Fatal(e)
		}
		verify(t, path, expected)
		verify(t, backupPath(path), orig)
		if change(path, p, false, guard, replace) == nil {
			t.Fatal("repeat accepted")
		}
		if e := change(path, p, true, guard, replace); e != nil {
			t.Fatal(e)
		}
		verify(t, path, orig)
		if e := change(path, p, false, guard, replace); e != nil {
			t.Fatal(e)
		}
		verify(t, path, expected)
	})
	t.Run("wrong_hash", func(t *testing.T) {
		bad := append([]byte(nil), orig...)
		bad[0] ^= 1
		path := newFile(t, bad)
		if change(path, p, false, guard, replace) == nil {
			t.Fatal("bad accepted")
		}
		verify(t, path, bad)
		if _, e := os.Stat(backupPath(path)); !os.IsNotExist(e) {
			t.Fatal("backup created")
		}
	})
	t.Run("backup_conflict", func(t *testing.T) {
		path := newFile(t, orig)
		os.WriteFile(backupPath(path), []byte("conflict"), 0600)
		if change(path, p, false, guard, replace) == nil {
			t.Fatal("conflict accepted")
		}
		verify(t, path, orig)
		verify(t, backupPath(path), []byte("conflict"))
	})
	t.Run("missing_backup", func(t *testing.T) {
		path := newFile(t, expected)
		if change(path, p, true, guard, replace) == nil {
			t.Fatal("restore accepted")
		}
		verify(t, path, expected)
	})
	t.Run("corrupt_backup", func(t *testing.T) {
		path := newFile(t, expected)
		os.WriteFile(backupPath(path), []byte("bad"), 0600)
		if change(path, p, true, guard, replace) == nil {
			t.Fatal("restore accepted")
		}
		verify(t, path, expected)
	})
	t.Run("guard_failure", func(t *testing.T) {
		path := newFile(t, orig)
		if change(path, p, false, func(string) error { return errors.New("busy") }, replace) == nil {
			t.Fatal("busy accepted")
		}
		verify(t, path, orig)
	})
	t.Run("replace_failure", func(t *testing.T) {
		path := newFile(t, orig)
		if change(path, p, false, guard, func(replacement) error { return errors.New("simulated failure") }) == nil {
			t.Fatal("failure accepted")
		}
		verify(t, path, orig)
		verify(t, backupPath(path), orig)
		files, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".siberian-*.tmp"))
		if len(files) != 0 {
			t.Fatal("temp leaked")
		}
	})
}

func TestSyntheticPatch(t *testing.T) {
	p := delta{Format: 1, Size: 5, Source: digest([]byte("abcde")), Target: digest([]byte("aXYde")), Changes: [][]json.RawMessage{{json.RawMessage("1"), json.RawMessage(`"5859"`)}}}
	got, e := p.apply([]byte("abcde"))
	if e != nil || string(got) != "aXYde" {
		t.Fatal(got, e)
	}
	if _, e = p.apply([]byte("abcdE")); e == nil {
		t.Fatal("wrong source accepted")
	}
	p.Changes[0][0] = json.RawMessage("4")
	if _, e = p.apply([]byte("abcde")); e == nil {
		t.Fatal("out of bounds accepted")
	}
	p.Changes[0][0] = json.RawMessage("2")
	if _, e = p.apply([]byte("abcde")); e == nil {
		t.Fatal("wrong target accepted")
	}
}

func TestCodePage(t *testing.T) {
	for _, tc := range []struct {
		acp  uint32
		want bool
	}{{1251, true}, {1252, false}, {65001, false}, {0, false}, {932, false}} {
		if compatibleACP(tc.acp) != tc.want {
			t.Errorf("ACP %d", tc.acp)
		}
	}
}

func TestLateChanges(t *testing.T) {
	p := delta{Format: 1, Size: 5, Source: digest([]byte("abcde")), Target: digest([]byte("aXYde")), Changes: [][]json.RawMessage{{json.RawMessage("1"), json.RawMessage(`"5859"`)}}}
	for _, name := range []string{"destination", "backup", "temporary", "late_guard", "restore_backup"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture.bin")
			orig := []byte("abcde")
			start := orig
			undo := name == "restore_backup"
			if undo {
				start = []byte("aXYde")
				if e := os.WriteFile(backupPath(path), orig, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if e := os.WriteFile(path, start, 0600); e != nil {
				t.Fatal(e)
			}
			called := 0
			replaced := false
			guard := func(string) error {
				called++
				if called == 2 {
					switch name {
					case "destination":
						return os.WriteFile(path, []byte("other"), 0600)
					case "backup", "restore_backup":
						return os.WriteFile(backupPath(path), []byte("other"), 0600)
					case "temporary":
						files, e := filepath.Glob(filepath.Join(filepath.Dir(path), ".siberian-*.tmp"))
						if e != nil || len(files) != 1 {
							t.Fatal(files, e)
						}
						return os.WriteFile(files[0], []byte("other"), 0600)
					case "late_guard":
						return errors.New("busy")
					}
				}
				return nil
			}
			if e := change(path, p, undo, guard, func(replacement) error { replaced = true; return nil }); e == nil || replaced {
				t.Fatal("unsafe replacement", e)
			}
			got, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			want := start
			if name == "destination" {
				want = []byte("other")
			}
			if !bytes.Equal(got, want) {
				t.Fatal("target changed unexpectedly")
			}
		})
	}
}

func TestReadFileBounds(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "large")
	f, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(maxFileSize + 1); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if _, e = readFile(p); e == nil {
		t.Fatal("large file accepted")
	}
	if _, e = readFile(dir); e == nil {
		t.Fatal("directory accepted")
	}
	small := filepath.Join(dir, "small")
	if e = os.WriteFile(small, []byte("abc"), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e = os.Symlink(small, link); e == nil {
		if _, e = readFile(link); e == nil {
			t.Fatal("symlink accepted")
		}
	}
}
