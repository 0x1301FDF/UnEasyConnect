//go:build darwin

package easyconnect

import (
	"bytes"
	"context"
	"encoding/base64"
	"os/exec"
	"time"
)

const darwinCollectorTimeout = 5 * time.Second

func collectDeviceIdentity() (DeviceIdentity, error) {
	disk := darwinDiskSerial()
	mac := darwinMAC()
	hostB64 := darwinHostNameB64()
	return buildUnixDeviceIdentity(disk, mac, hostB64)
}

func runDarwinCommand(stdin []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinCollectorTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.Output()
}

func darwinDiskSerial() string {
	out, err := runDarwinCommand(nil, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice", "-a")
	if err != nil {
		return ""
	}
	return parseDarwinPlatformSerialPlist(out)
}

func darwinMAC() string {
	for _, iface := range []string{"en0", "en1", "en2"} {
		out, err := runDarwinCommand(nil, "/usr/sbin/networksetup", "-getmacaddress", iface)
		if err != nil {
			continue
		}
		if mac := parseNetworksetupMAC(string(out)); mac != "" {
			return mac
		}
		// Match ECAgent: once networksetup succeeds on an interface, stop.
		return ""
	}
	return ""
}

func darwinHostNameB64() string {
	out, err := runDarwinCommand(nil, "/usr/sbin/scutil", "--get", "ComputerName")
	if err != nil {
		return base64.StdEncoding.EncodeToString([]byte(defaultHIDHostName))
	}
	// Preserve trailing LF from the final line to match ECAgent's fgets loop.
	raw := []byte(lastLinePreserveNewline(string(out)))
	if len(raw) == 0 {
		return base64.StdEncoding.EncodeToString([]byte(defaultHIDHostName))
	}
	encoded := darwinEncodeHostNameBytes(raw)
	return base64.StdEncoding.EncodeToString(encoded)
}

func darwinEncodeHostNameBytes(raw []byte) []byte {
	asciiOnly := true
	for _, b := range raw {
		if b >= 0x80 {
			asciiOnly = false
			break
		}
	}
	if asciiOnly {
		return raw
	}
	// ECAgent converts UTF-8 to GB18030 (max 1023 bytes) and falls back to UTF-8.
	gb, err := runDarwinCommand(raw, "/usr/bin/iconv", "-f", "UTF-8", "-t", "GB18030")
	if err == nil && len(gb) > 0 && len(gb) < 1024 {
		return gb
	}
	return raw
}
