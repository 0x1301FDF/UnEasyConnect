package client

import (
	"os"
	"os/exec"
	"syscall"
)

func prepareUserCommand(cmd *exec.Cmd) (string, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return os.UserHomeDir()
}
