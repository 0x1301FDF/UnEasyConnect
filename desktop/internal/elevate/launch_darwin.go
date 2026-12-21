package elevate

import (
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

func peerCredentials(fd int) (int, uint32, error) {
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0, 0, err
	}
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	return pid, cred.Uid, nil
}

// Pass paths as AppleScript arguments, never as source. The authorization
// dialog belongs to macOS and the app does not receive an admin password.
const authorizeScript = `on run argv
 set cmd to "exec"
 repeat with arg in argv
  set cmd to cmd & " " & quoted form of (contents of arg)
 end repeat
 do shell script cmd with administrator privileges
end run`

func authorize(exe, path, pid string, _ chan<- uint32) error {
	out, err := exec.Command("/usr/bin/osascript", "-e", authorizeScript, "--", exe, helperFlag, path, pid).CombinedOutput()
	if err == nil {
		return nil
	}
	if strings.Contains(string(out), "(-128)") {
		return ErrCanceled
	}
	return fmt.Errorf("macOS 系统 TUN 授权失败：%s (%w)", strings.TrimSpace(string(out)), err)
}
