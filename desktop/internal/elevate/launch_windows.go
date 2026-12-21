package elevate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func privileged() bool { return windows.GetCurrentProcessToken().IsElevated() }

const pipePrefix = `\\.\pipe\UnEasyConnect-`

func listen() (net.Listener, func(), error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	acl := "D:P(A;;GA;;;BA)(A;;GA;;;" + user.User.Sid.String() + ")"
	l, err := winio.ListenPipe(pipePrefix+rand.Text(), &winio.PipeConfig{SecurityDescriptor: acl, InputBufferSize: 65536, OutputBufferSize: 65536})
	if err != nil {
		return nil, nil, err
	}
	return l, func() { l.Close() }, nil
}
func pipeHandle(c net.Conn) windows.Handle { return windows.Handle(c.(interface{ Fd() uintptr }).Fd()) }
func dialParent(path string, pid int) (net.Conn, error) {
	if !strings.HasPrefix(path, pipePrefix) {
		return nil, errors.New("invalid pipe name")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// go-winio uses anonymous SQOS so the GUI cannot impersonate the helper.
	c, err := winio.DialPipeContext(ctx, path)
	if err != nil {
		return nil, err
	}
	var server uint32
	if windows.GetNamedPipeServerProcessId(pipeHandle(c), &server) != nil || int(server) != pid {
		c.Close()
		return nil, errors.New("invalid TUN parent")
	}
	return c, nil
}
func verifyHelper(ctx context.Context, c net.Conn, launched <-chan uint32) error {
	var actual uint32
	if err := windows.GetNamedPipeClientProcessId(pipeHandle(c), &actual); err != nil {
		return err
	}
	select {
	case expected := <-launched:
		if expected == 0 || expected != actual {
			return errors.New("无法验证临时网络进程身份")
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// SHELLEXECUTEINFOW. Request a process handle so that a same-user pipe
// client cannot race UAC and impersonate the newly elevated process.
type executeInfo struct {
	Size, Mask                        uint32
	Window                            windows.Handle
	Verb, File, Parameters, Directory *uint16
	Show                              int32
	Instance, IDList                  uintptr
	Class                             *uint16
	ClassKey                          uintptr
	HotKey                            uint32
	Icon                              uintptr
	Process                           windows.Handle
}

func authorize(exe, path, pid string, launched chan<- uint32) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	info := executeInfo{Mask: 0x40 | 0x100 | 0x400, Show: windows.SW_HIDE}
	info.Size = uint32(unsafe.Sizeof(info))
	info.Verb, _ = windows.UTF16PtrFromString("runas")
	info.File, _ = windows.UTF16PtrFromString(exe)
	info.Directory, _ = windows.UTF16PtrFromString(system)
	info.Parameters, _ = windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{helperFlag, path, pid}))
	proc := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	ok, _, err := proc.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return ErrCanceled
		}
		return fmt.Errorf("Windows UAC 授权失败：%w", err)
	}
	defer windows.CloseHandle(info.Process)
	child, err := windows.GetProcessId(info.Process)
	if err != nil {
		return err
	}
	launched <- child
	_, err = windows.WaitForSingleObject(info.Process, windows.INFINITE)
	return err
}

func prepare() error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	if err = os.Chdir(system); err != nil {
		return err
	}
	if err = windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32); err != nil {
		return err
	}
	ps := filepath.Join(system, "WindowsPowerShell", "v1.0")
	if err = os.Setenv("PATH", system+";"+ps); err != nil {
		return err
	}
	if err = os.Setenv("PSModulePath", filepath.Join(ps, "Modules")); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if _, err = os.Stat(path); os.IsNotExist(err) {
		path = filepath.Join(system, "wintun.dll")
	}
	return loadWintun(path)
}

// Verify Authenticode and hold the file against replacement while loading
// the driver library. Only search System32 for its dependencies.
func loadWintun(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	file, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("无法打开 wintun.dll，请将官方 DLL 放在程序旁：%w", err)
	}
	defer windows.CloseHandle(file)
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
	_, err = windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return fmt.Errorf("无法加载 wintun.dll，请检查系统架构：%w", err)
	}
	return nil
}
