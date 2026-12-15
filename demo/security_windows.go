//go:build windows

package patchdemo

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// kernel32.dll is in Go's internal system DLL allowlist. Resolve the other
// libraries through the actual Windows system directory, not PATH or CWD.
func systemDLL(name string) *syscall.LazyDLL {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	var buf [32768]uint16
	n, _, e := kernel.NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		panic(fmt.Sprintf("GetSystemDirectoryW: %v", e))
	}
	return syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(buf[:n]), name))
}
func activeACP() uint32 { n, _, _ := k.NewProc("GetACP").Call(); return uint32(n) }

// Install only in ordinary local directories. Reject UNC, devices, ADS,
// relative paths, and reparse points (including junctions) on the path.
func validateLocalPath(path string) error {
	vol := filepath.VolumeName(path)
	if len(vol) != 2 || vol[1] != ':' || !filepath.IsAbs(path) || strings.Contains(path[2:], ":") || filepath.Clean(path) != path || strings.HasSuffix(path, " ") || strings.HasSuffix(path, ".") {
		return errors.New("Выберите обычный абсолютный путь на локальном диске")
	}
	root := vol + `\`
	typ, _, _ := k.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(w(root))))
	if typ != 3 {
		return errors.New("Поддерживаются только локальные стационарные диски")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		attrs, e := syscall.GetFileAttributes(w(dir))
		if e != nil {
			return e
		}
		if attrs&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return errors.New("Ссылки и точки повторной обработки в пути не поддерживаются")
		}
		if dir == root || filepath.Dir(dir) == dir {
			break
		}
	}
	return nil
}

// Hold a read handle that denies writes and, unless requested, deletion.
// Verify the actual opened file, not just metadata from a separate lookup.
func lockedFile(path string, share uint32) (*os.File, error) {
	h, e := syscall.CreateFile(w(path), syscall.GENERIC_READ, share, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(h), path)
	var info syscall.ByHandleFileInformation
	if e = syscall.GetFileInformationByHandle(h, &info); e != nil {
		f.Close()
		return nil, e
	}
	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 || info.FileSizeHigh != 0 || info.FileSizeLow > maxFileSize {
		f.Close()
		return nil, errors.New("Нужен обычный файл без ссылок (до 32 МБ)")
	}
	return f, nil
}
func lockedHash(path, hash string, share uint32) (*os.File, error) {
	f, e := lockedFile(path, share)
	if e != nil {
		return nil, e
	}
	b, e := readBounded(f)
	if e != nil {
		f.Close()
		return nil, e
	}
	if digest(b) != hash {
		f.Close()
		return nil, errors.New("Файл изменился перед заменой: " + path)
	}
	return f, nil
}
func guard(path string) error {
	if e := validateLocalPath(path); e != nil {
		return e
	}
	if e := processGuard(); e != nil {
		return e
	}
	f, e := lockedFile(path, 0)
	if e != nil {
		return fmt.Errorf("EXE занят или недоступен: %w", e)
	}
	return f.Close()
}
func replace(r replacement) error {
	if e := validateLocalPath(r.dst); e != nil {
		return e
	}
	// Backup stays locked until after the replacement. Temp is readable and
	// renameable, but not writable. Destination denies all sharing until the
	// last moment; MoveFileEx requires us to close it before the rename.
	bak, e := lockedHash(backupPath(r.dst), r.backupHash, syscall.FILE_SHARE_READ)
	if e != nil {
		return e
	}
	defer bak.Close()
	tmp, e := lockedHash(r.src, r.newHash, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_DELETE)
	if e != nil {
		return e
	}
	defer tmp.Close()
	dst, e := lockedHash(r.dst, r.oldHash, 0)
	if e != nil {
		return e
	}
	defer dst.Close()
	if e = processGuard(); e != nil {
		return e
	}
	if e = validateLocalPath(r.dst); e != nil {
		return e
	}
	if e = dst.Close(); e != nil {
		return e
	}
	n, _, err := k.NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(w(r.src))), uintptr(unsafe.Pointer(w(r.dst))), 1|8)
	if n == 0 {
		return fmt.Errorf("Не удалось заменить файл: %v", err)
	}
	return nil
}

var k = syscall.NewLazyDLL("kernel32.dll")

func w(s string) *uint16 { return syscall.StringToUTF16Ptr(s) }

var errRunning = errors.New("Закройте тестовый процесс перед продолжением")

type processEntry struct {
	Size, Usage, ProcessID             uint32
	DefaultHeapID                      uintptr
	ModuleID, Threads, ParentProcessID uint32
	PriClassBase                       int32
	Flags                              uint32
	Exe                                [260]uint16
}

func processGuard() error {
	snap, _, e := k.NewProc("CreateToolhelp32Snapshot").Call(2, 0)
	if snap == ^uintptr(0) {
		return fmt.Errorf("Не удалось проверить процессы: %v", e)
	}
	defer k.NewProc("CloseHandle").Call(snap)
	var pe processEntry
	pe.Size = uint32(unsafe.Sizeof(pe))
	first := k.NewProc("Process32FirstW")
	next := k.NewProc("Process32NextW")
	r, _, e := first.Call(snap, uintptr(unsafe.Pointer(&pe)))
	if r == 0 {
		return fmt.Errorf("Не удалось проверить процессы: %v", e)
	}
	for r != 0 {
		n := syscall.UTF16ToString(pe.Exe[:])
		if strings.EqualFold(n, "fixture.exe") {
			return errRunning
		}
		r, _, e = next.Call(snap, uintptr(unsafe.Pointer(&pe)))
	}
	if e != syscall.Errno(18) {
		return fmt.Errorf("Не удалось завершить проверку процессов: %v", e)
	}
	return nil
}
