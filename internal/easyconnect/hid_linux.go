//go:build linux

package easyconnect

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	hdioGetIdentity = 0x030d
	sgIOIoctl       = 0x2285
	siocGIFHWAddr   = 0x8927
	sgDxferFromDev  = -3
)

type sgIOHdr struct {
	interfaceID    int32
	dxferDirection int32
	cmdLen         uint8
	mxSbLen        uint8
	iovecCount     uint16
	dxferLen       uint32
	dxferp         uintptr
	cmdp           uintptr
	sbp            uintptr
	timeout        uint32
	flags          uint32
	packID         int32
	usrPtr         uintptr
	status         uint8
	maskedStatus   uint8
	msgStatus      uint8
	sbLenWr        uint8
	hostStatus     uint16
	driverStatus   uint16
	resid          int32
	duration       uint32
	info           uint32
}

type linuxIfreqHWAddr struct {
	name     [16]byte
	saFamily uint16
	saData   [14]byte
	_        [8]byte // Extra padding matching struct ifreq (40 bytes on 64-bit).
}

func collectDeviceIdentity() (DeviceIdentity, error) {
	disk := linuxDiskSerial()
	mac := linuxMAC()
	hostB64 := linuxHostNameB64()
	return buildUnixDeviceIdentity(disk, mac, hostB64)
}

func linuxDiskSerial() string {
	status := -1
	var serial string
	for _, dev := range []string{"/dev/sda", "/dev/sdb", "/dev/sdc", "/dev/sdd"} {
		if status != -1 {
			break
		}
		serial, status = readLinuxSDDisk(dev)
	}
	for _, dev := range []string{"/dev/hda", "/dev/hdb", "/dev/hdc", "/dev/hdd"} {
		if status != -1 {
			break
		}
		serial, status = readLinuxHDDisk(dev)
	}
	if status != 0 {
		return ""
	}
	return serial
}

func readLinuxSDDisk(path string) (string, int) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", -1
	}
	defer unix.Close(fd)

	// Match svpnservice: issue HDIO_GET_IDENTITY first; only proceed to SG_IO on success.
	var hdBuf [512]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), hdioGetIdentity, uintptr(unsafe.Pointer(&hdBuf[0]))); errno != 0 {
		return "", -1
	}

	var identify [512]byte
	var sense [32]byte
	var cdb [16]byte
	cdb[0] = 0x85 // ATA PASS-THROUGH (16)
	cdb[1] = 0x08 // PIO Data-In
	cdb[2] = 0x2e // CK_COND | T_DIR | BYT_BLOK | T_LENGTH=2
	cdb[13] = 0x40
	cdb[14] = 0xec // ATA IDENTIFY DEVICE

	hdr := sgIOHdr{
		interfaceID:    'S',
		dxferDirection: sgDxferFromDev,
		cmdLen:         uint8(len(cdb)),
		mxSbLen:        uint8(len(sense)),
		dxferLen:       uint32(len(identify)),
		dxferp:         uintptr(unsafe.Pointer(&identify[0])),
		cmdp:           uintptr(unsafe.Pointer(&cdb[0])),
		sbp:            uintptr(unsafe.Pointer(&sense[0])),
		timeout:        10000,
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), sgIOIoctl, uintptr(unsafe.Pointer(&hdr)))
	runtime.KeepAlive(&identify)
	runtime.KeepAlive(&cdb)
	runtime.KeepAlive(&sense)
	if errno != 0 {
		return "", -1
	}
	if hdr.hostStatus != 0 || hdr.driverStatus != 8 || (hdr.status != 0 && hdr.status != 2) {
		return "", -2
	}
	if sense[0] != 0x72 || sense[7] <= 0x0d || sense[8] != 0x09 || sense[9] <= 0x0b {
		return "", -3
	}
	return parseLinuxSGIODiskSerial(identify[:]), 0
}

func readLinuxHDDisk(path string) (string, int) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", -1
	}
	defer unix.Close(fd)

	var hdBuf [512]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), hdioGetIdentity, uintptr(unsafe.Pointer(&hdBuf[0]))); errno != 0 {
		return "", -1
	}
	return parseLinuxHDIOSerial(hdBuf[:]), 0
}

func linuxMAC() string {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return ""
	}
	names := parseProcNetDev(string(data))
	hwSet := make(map[string]struct{})
	var fallback []string
	for _, name := range names {
		if _, err := os.Stat("/sys/class/net/" + name + "/device"); err == nil {
			hwSet[name] = struct{}{}
		} else if len(fallback) < 100 {
			fallback = append(fallback, name)
		}
	}
	hwList := make([]string, 0, len(hwSet))
	for name := range hwSet {
		hwList = append(hwList, name)
	}
	// svpnservice stores hardware interfaces in std::set<std::string> (lexicographical).
	slices.Sort(hwList)

	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(sock)

	// Group 1 (hardware NICs): first SIOCGIFHWADDR success wins, without all-zero filtering.
	for _, name := range hwList {
		if mac, ok := linuxIfaceMAC(sock, name); ok {
			return mac
		}
	}
	// Group 2 (other NICs in /proc/net/dev order): skip all-zero MACs.
	for _, name := range fallback {
		if mac, ok := linuxIfaceMAC(sock, name); ok && mac != defaultHIDMAC {
			return mac
		}
	}
	return ""
}

func linuxIfaceMAC(sock int, name string) (string, bool) {
	if len(name) == 0 || len(name) >= 16 {
		return "", false
	}
	var req linuxIfreqHWAddr
	copy(req.name[:], name)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(sock), siocGIFHWAddr, uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return "", false
	}
	return fmt.Sprintf("%02x-%02x-%02x-%02x-%02x-%02x",
		req.saData[0], req.saData[1], req.saData[2],
		req.saData[3], req.saData[4], req.saData[5]), true
}

func linuxHostNameB64() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return base64.StdEncoding.EncodeToString([]byte(defaultHIDHostName))
	}
	raw := uts.Nodename[:]
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	if len(raw) == 0 {
		return base64.StdEncoding.EncodeToString([]byte(defaultHIDHostName))
	}
	return base64.StdEncoding.EncodeToString(raw)
}
