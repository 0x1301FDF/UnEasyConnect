package systemtun

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Both the CLI and the elevated desktop helper reach this point only for TUN.
// Keep the verified module loaded so wireguard-go's basename lookup reuses it.
var wintunMu sync.Mutex
var wintunModule windows.Handle

func ensureWintun() error {
	wintunMu.Lock()
	defer wintunMu.Unlock()
	if wintunModule != 0 {
		return nil
	}
	// Use the system's protected Program Files tree, never a user-writable
	// working directory, profile or temporary directory for elevated code.
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	root = filepath.Join(root, "UnEasyConnect", "Wintun")
	path, err := cacheWintun(root, wintunDLL)
	if err != nil {
		return fmt.Errorf("写入 wintun.dll 失败，请检查管理员权限及文件是否被占用：%w", err)
	}
	return loadWintun(path)
}

func loadWintun(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// Deny writes and replacement until verification and loading are complete.
	file, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(file), path)
	defer f.Close()
	if err := checkWintun(f, len(wintunDLL), sha256.Sum256(wintunDLL)); err != nil {
		return err
	}
	if _, err = f.Seek(0, 0); err != nil {
		return err
	}
	info := windows.WinTrustFileInfo{FilePath: name, File: file}
	info.Size = uint32(unsafe.Sizeof(info))
	data := windows.WinTrustData{UIChoice: windows.WTD_UI_NONE, UnionChoice: windows.WTD_CHOICE_FILE, StateAction: windows.WTD_STATEACTION_VERIFY, ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL, FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&info)}
	data.Size = uint32(unsafe.Sizeof(data))
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	if err != nil {
		return fmt.Errorf("wintun.dll 数字签名校验失败：%w", err)
	}
	module, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return fmt.Errorf("无法加载内置 wintun.dll：%w", err)
	}
	var resolved windows.Handle
	base, _ := windows.UTF16PtrFromString("wintun.dll")
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, base, &resolved); err != nil || resolved != module {
		windows.FreeLibrary(module)
		return fmt.Errorf("wintun.dll 加载路径冲突")
	}
	wintunModule = module
	return nil
}
