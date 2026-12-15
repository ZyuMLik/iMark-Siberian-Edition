package patchdemo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type delta struct {
	Format  int                 `json:"format"`
	Version string              `json:"version"`
	Size    int                 `json:"size"`
	Source  string              `json:"source_sha256"`
	Target  string              `json:"target_sha256"`
	Changes [][]json.RawMessage `json:"changes"`
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func (p delta) state(b []byte) string {
	if len(b) == p.Size {
		switch digest(b) {
		case p.Source:
			return "original"
		case p.Target:
			return "localized"
		}
	}
	return "unknown"
}
func (p delta) apply(b []byte) ([]byte, error) {
	if p.state(b) != "original" {
		return nil, errors.New("SHA-256 не совпадает с поддерживаемым оригиналом")
	}
	out := append([]byte(nil), b...)
	end := 0
	for _, r := range p.Changes {
		var pos int
		var s string
		if len(r) != 2 || json.Unmarshal(r[0], &pos) != nil || json.Unmarshal(r[1], &s) != nil {
			return nil, errors.New("Некорректная запись патча")
		}
		v, e := hex.DecodeString(s)
		if e != nil || pos < end || pos > len(out) || len(v) == 0 || len(v) > len(out)-pos {
			return nil, errors.New("Некорректный диапазон патча")
		}
		copy(out[pos:], v)
		end = pos + len(v)
	}
	if p.state(out) != "localized" {
		return nil, errors.New("Контрольная сумма результата не совпала")
	}
	return out, nil
}
func backupPath(path string) string { return path + ".siberian-original.bak" }

const maxFileSize = 32 * 1024 * 1024

func readBounded(r io.Reader) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, maxFileSize+1))
	if e != nil {
		return nil, e
	}
	if len(b) > maxFileSize {
		return nil, errors.New("Файл больше 32 МБ")
	}
	return b, nil
}
func readFile(path string) ([]byte, error) {
	s, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !s.Mode().IsRegular() || s.Size() > maxFileSize {
		return nil, errors.New("Нужен обычный файл (до 32 МБ)")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !opened.Mode().IsRegular() || !os.SameFile(s, opened) || opened.Size() > maxFileSize {
		return nil, errors.New("Файл изменился или не является обычным файлом")
	}
	return readBounded(f)
}
func saveBackup(path string, b []byte, p delta) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(e, os.ErrExist) {
		old, e := readFile(path)
		if e != nil {
			return e
		}
		if p.state(old) != "original" {
			return errors.New("Существующая резервная копия не совпадает с оригиналом; не перезаписываем")
		}
		return nil
	}
	if e != nil {
		return e
	}
	// Do not unlink a failed backup by name: another process might have
	// replaced the directory entry. A partial backup blocks subsequent runs.
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	check, e := readFile(path)
	if e != nil {
		return e
	}
	if p.state(check) != "original" {
		return errors.New("Проверка резервной копии не пройдена")
	}
	return nil
}

// replace must revalidate expected hashes and replace an existing file on the same volume.
type replacement struct{ src, dst, oldHash, newHash, backupHash string }
type replaceFunc func(replacement) error

func change(path string, p delta, restore bool, guard func(string) error, replace replaceFunc) error {
	if !strings.EqualFold(filepath.Base(path), "fixture.bin") {
		return errors.New("Выберите файл fixture.bin")
	}
	if e := guard(path); e != nil {
		return e
	}
	b, e := readFile(path)
	if e != nil {
		return e
	}
	s := p.state(b)
	if s == "unknown" {
		return fmt.Errorf("Неподдерживаемый файл. Файлы не изменены. SHA-256: %s", digest(b))
	}
	var out []byte
	if restore {
		if s == "original" {
			return errors.New("Уже установлен оригинал")
		}
		out, e = readFile(backupPath(path))
		if e != nil {
			return fmt.Errorf("Резервная копия недоступна: %w", e)
		}
		if p.state(out) != "original" {
			return errors.New("Резервная копия не соответствует оригиналу")
		}
	} else {
		if s == "localized" {
			return errors.New("Эта русификация уже установлена")
		}
		out, e = p.apply(b)
		if e != nil {
			return e
		}
		if e = saveBackup(backupPath(path), b, p); e != nil {
			return e
		}
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".siberian-*.tmp")
	if e != nil {
		return e
	}
	tmp := f.Name()
	tempInfo, e := f.Stat()
	if e != nil {
		f.Close()
		return e
	}
	defer func() {
		// Do not knowingly remove a different object if the name was replaced.
		if current, err := os.Lstat(tmp); err == nil && os.SameFile(tempInfo, current) {
			_ = os.Remove(tmp)
		}
	}()
	if _, e = f.Write(out); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	check, e := readFile(tmp)
	if e != nil {
		return e
	}
	if digest(check) != digest(out) {
		return errors.New("Ошибка проверки временного файла")
	}
	if e = guard(path); e != nil {
		return e
	}
	current, e := readFile(path)
	if e != nil {
		return e
	}
	if digest(current) != digest(b) {
		return errors.New("Файл изменился во время операции; остановка")
	}
	// A backup changed during staging must never be accepted.
	backup, e := readFile(backupPath(path))
	if e != nil {
		return e
	}
	if p.state(backup) != "original" {
		return errors.New("Резервная копия изменилась во время операции")
	}
	check, e = readFile(tmp)
	if e != nil {
		return e
	}
	if digest(check) != digest(out) {
		return errors.New("Временный файл изменился во время операции")
	}
	if e = replace(replacement{tmp, path, digest(b), digest(out), p.Source}); e != nil {
		return e
	}
	check, e = readFile(path)
	if e != nil {
		return fmt.Errorf("Замена выполнена, но чтение результата не удалось: %w", e)
	}
	if digest(check) != digest(out) {
		return errors.New("Замена выполнена, но итоговый SHA-256 не совпал; сохраните резервную копию")
	}
	return nil
}

// The localized binary contains ANSI strings encoded in Windows-1251.
// Restoring the original is intentionally allowed on every code page.
func compatibleACP(acp uint32) bool { return acp == 1251 }
