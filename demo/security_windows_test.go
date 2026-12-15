//go:build windows

package patchdemo

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Run on a local disk with every fixture.exe instance closed. Synthetic files only.
func TestWindowsReplacement(t *testing.T) {
	if e := processGuard(); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []string{"normal", "wrong_target", "wrong_temp", "wrong_backup", "locked_target", "hardlink"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "fixture.bin")
			src := filepath.Join(dir, "stage.tmp")
			bak := backupPath(dst)
			for p, s := range map[string]string{dst: "before", src: "after", bak: "original"} {
				if e := os.WriteFile(p, []byte(s), 0600); e != nil {
					t.Fatal(e)
				}
			}
			var held *os.File
			switch tc {
			case "wrong_target":
				os.WriteFile(dst, []byte("other"), 0600)
			case "wrong_temp":
				os.WriteFile(src, []byte("other"), 0600)
			case "wrong_backup":
				os.WriteFile(bak, []byte("other"), 0600)
			case "locked_target":
				var e error
				held, e = lockedFile(dst, syscall.FILE_SHARE_READ)
				if e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(dst, filepath.Join(dir, "alias.exe")); e != nil {
					t.Skip(e)
				}
			}
			e := replace(replacement{src, dst, digest([]byte("before")), digest([]byte("after")), digest([]byte("original"))})
			if held != nil {
				held.Close()
			}
			if (tc == "normal") != (e == nil) {
				t.Fatal(tc, e)
			}
			got, e := os.ReadFile(dst)
			if e != nil {
				t.Fatal(e)
			}
			want := "before"
			if tc == "normal" {
				want = "after"
			}
			if tc == "wrong_target" {
				want = "other"
			}
			if string(got) != want {
				t.Fatal("wrong destination", string(got))
			}
		})
	}
}
func TestWindowsRejectPaths(t *testing.T) {
	for _, p := range []string{`fixture.bin`, `C:fixture.bin`, `\\server\share\fixture.bin`, `\\?\C:\fixture.bin`, `C:\foo\fixture.bin:stream`, `C:\foo\..\fixture.bin`} {
		if validateLocalPath(p) == nil {
			t.Error("accepted", p)
		}
	}
}
