//go:build windows

package easyconnect

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	ioctlDFPGetVersion              = 0x00074080
	ioctlDFPReceiveDriveData        = 0x0007c088
	ioctlScsiMiniport               = 0x0004d008
	ioctlScsiMiniportIdentify       = 0x001b0501
	ioctlStorageQueryProperty       = 0x002d1400
	ioctlStorageGetMediaSerial      = 0x002d0c10
	winAdapterTypeEthernet          = 6
	winAdapterTypeIEEE80211         = 71
	winNetClassGUID                 = "{4D36E972-E325-11CE-BFC1-08002bE10318}"
	winNetClassKey                  = `SYSTEM\CurrentControlSet\Control\Class\` + winNetClassGUID
	winUSBEnumKey                   = `SYSTEM\CurrentControlSet\Enum\USB`
	winNCFPhysical             uint = 0x4
)

var (
	modIPHlpAPI         = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetAdaptersInfo = modIPHlpAPI.NewProc("GetAdaptersInfo")
	procGetBestIf       = modIPHlpAPI.NewProc("GetBestInterface")
	modWs2_32           = windows.NewLazySystemDLL("ws2_32.dll")
	procGetHostName     = modWs2_32.NewProc("gethostname")
)

// ipAdapterInfoPrefix mirrors the prefix of Win32 IP_ADAPTER_INFO up through Type.
// Alignment matches both 32-bit and 64-bit Windows SDK definitions.
type ipAdapterInfoPrefix struct {
	Next          *ipAdapterInfoPrefix
	ComboIndex    uint32
	AdapterName   [260]byte
	Description   [132]byte
	AddressLength uint32
	Address       [8]byte
	Index         uint32
	Type          uint32
}

type winAdapterEntry struct {
	name        string
	description []byte
	addr        []byte
	index       uint32
	ifType      uint32
}

func collectDeviceIdentity() (DeviceIdentity, error) {
	diskV1 := winDiskSerial(false)
	diskV2 := diskV1
	if diskV2 == "" {
		diskV2 = winReadPhysicalDriveSmart()
	}
	adapters := winEnumAdapters()
	excluded := winLoadExcludedNICs()
	physMAC := winPhysicalMAC(adapters, excluded)
	bestMAC := winBestMAC(adapters)
	cVol := winVolumeSerial(`C:\`)
	fallbackVol := cVol
	if fallbackVol == "" {
		fallbackVol = winFirstVolumeSerial()
	}
	hostname := winHostName()
	return winBuildDeviceIdentity(diskV2, diskV1, physMAC, bestMAC, fallbackVol, cVol, hostname)
}

func winDiskSerial(includeSmart bool) string {
	if s := winReadPhysicalDriveAdmin(); s != "" {
		return s
	}
	if s := winReadIdeAsScsi(); s != "" {
		return s
	}
	if s := winReadPhysicalDriveZeroRights(); s != "" {
		return s
	}
	if includeSmart {
		if s := winReadPhysicalDriveSmart(); s != "" {
			return s
		}
	}
	return ""
}

func winOpenDevice(name string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
}

func winReadPhysicalDriveAdmin() string {
	for drive := 0; drive < 16; drive++ {
		h, err := winOpenDevice(fmt.Sprintf(`\\.\PhysicalDrive%d`, drive), windows.GENERIC_READ|windows.GENERIC_WRITE)
		if err != nil {
			continue
		}
		var ver [24]byte
		var returned uint32
		err = windows.DeviceIoControl(h, ioctlDFPGetVersion, nil, 0, &ver[0], uint32(len(ver)), &returned, nil)
		if err == nil && ver[3] > 0 {
			cmd := byte(0xEC) // ATA IDENTIFY DEVICE
			if (ver[3]>>uint(drive))&0x10 != 0 {
				cmd = 0xA1 // ATAPI IDENTIFY PACKET DEVICE
			}
			serial := winDoIdentify(h, byte(drive), cmd)
			if winIsValidDiskSerial(serial) {
				windows.CloseHandle(h)
				return serial
			}
		}
		windows.CloseHandle(h)
	}
	return ""
}

func winReadPhysicalDriveSmart() string {
	for drive := 0; drive < 16; drive++ {
		h, err := winOpenDevice(fmt.Sprintf(`\\.\PhysicalDrive%d`, drive), windows.GENERIC_READ|windows.GENERIC_WRITE)
		if err != nil {
			continue
		}
		var ver [24]byte
		var returned uint32
		err = windows.DeviceIoControl(h, ioctlDFPGetVersion, nil, 0, &ver[0], uint32(len(ver)), &returned, nil)
		if err == nil && ver[4]&1 != 0 {
			serial := winDoIdentify(h, byte(drive), 0xEC)
			if winIsValidDiskSerial(serial) {
				windows.CloseHandle(h)
				return serial
			}
		}
		windows.CloseHandle(h)
	}
	return ""
}

func winDoIdentify(h windows.Handle, drive, cmd byte) string {
	// SENDCMDINPARAMS (packed 1-byte alignment, 32 bytes excluding 1-byte tail).
	var inBuf [33]byte
	binary.LittleEndian.PutUint32(inBuf[0:4], 512)
	inBuf[5] = 1                         // bSectorCountReg
	inBuf[6] = 1                         // bSectorNumberReg
	inBuf[9] = 0xA0 | ((drive & 1) << 4) // bDriveHeadReg
	inBuf[10] = cmd                      // bCommandReg
	inBuf[12] = drive                    // bDriveNumber

	// SENDCMDOUTPARAMS header (16 bytes) + 512-byte IDENTIFY sector.
	var outBuf [16 + 512]byte
	var returned uint32
	err := windows.DeviceIoControl(h, ioctlDFPReceiveDriveData, &inBuf[0], 32, &outBuf[0], uint32(len(outBuf)), &returned, nil)
	if err != nil {
		return ""
	}
	return winDecodeIdentifySerial(outBuf[16:])
}

func winReadIdeAsScsi() string {
	for controller := 0; controller < 16; controller++ {
		h, err := winOpenDevice(fmt.Sprintf(`\\.\Scsi%d:`, controller), windows.GENERIC_READ|windows.GENERIC_WRITE)
		if err != nil {
			continue
		}
		for drive := 0; drive < 2; drive++ {
			// SRB_IO_CONTROL (28 bytes) + SENDCMDINPARAMS / SENDCMDOUTPARAMS + 512-byte sector.
			var buf [28 + 32 + 512]byte
			binary.LittleEndian.PutUint32(buf[0:4], 28)
			copy(buf[4:12], "SCSIDISK")
			binary.LittleEndian.PutUint32(buf[12:16], 10) // SRB_IO_CONTROL.Timeout is in seconds.
			binary.LittleEndian.PutUint32(buf[16:20], ioctlScsiMiniportIdentify)
			binary.LittleEndian.PutUint32(buf[24:28], 512)

			// SENDCMDINPARAMS at offset 28.
			binary.LittleEndian.PutUint32(buf[28:32], 512)
			buf[28+5] = 1
			buf[28+6] = 1
			buf[28+9] = 0xA0 | (byte(drive&1) << 4)
			buf[28+10] = 0xEC
			buf[28+12] = byte(drive)

			var returned uint32
			err := windows.DeviceIoControl(h, ioctlScsiMiniport, &buf[0], 28+32, &buf[0], uint32(len(buf)), &returned, nil)
			if err != nil {
				continue
			}
			// SENDCMDOUTPARAMS starts at offset 28, data sector starts at 28 + 16 = 44.
			serial := winDecodeIdentifySerial(buf[44 : 44+512])
			if winIsValidDiskSerial(serial) {
				windows.CloseHandle(h)
				return serial
			}
		}
		windows.CloseHandle(h)
	}
	return ""
}

func winReadPhysicalDriveZeroRights() string {
	for drive := 0; drive < 16; drive++ {
		h, err := winOpenDevice(fmt.Sprintf(`\\.\PhysicalDrive%d`, drive), 0)
		if err != nil {
			continue
		}
		// STORAGE_PROPERTY_QUERY (StorageDeviceProperty=0, PropertyStandardQuery=0).
		var query [12]byte
		outBuf := make([]byte, 10000)
		var returned uint32
		if err := windows.DeviceIoControl(h, ioctlStorageQueryProperty, &query[0], uint32(len(query)), &outBuf[0], uint32(len(outBuf)), &returned, nil); err == nil && returned >= 0x1c {
			offset := binary.LittleEndian.Uint32(outBuf[0x18:0x1c])
			if offset > 0 && int(offset) < len(outBuf) {
				raw := winCStr(outBuf[offset:])
				serial := winFlipAndCodeBytes(raw)
				if winIsValidDiskSerial(serial) {
					windows.CloseHandle(h)
					return serial
				}
			}
		}
		// Fallback: IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER.
		clear(outBuf)
		returned = 0
		if err := windows.DeviceIoControl(h, ioctlStorageGetMediaSerial, nil, 0, &outBuf[0], uint32(len(outBuf)), &returned, nil); err == nil && returned > 16 {
			serial := winCStr(outBuf[16:])
			if winIsValidDiskSerial(serial) {
				windows.CloseHandle(h)
				return serial
			}
		}
		windows.CloseHandle(h)
	}
	return ""
}

func winDecodeIdentifySerial(sector []byte) string {
	if len(sector) < 40 {
		return ""
	}
	var words [10]uint16
	for i := 0; i < 10; i++ {
		off := (10 + i) * 2
		words[i] = binary.LittleEndian.Uint16(sector[off : off+2])
	}
	return winConvertToString(words[:])
}

func winCStr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func winEnumAdapters() []winAdapterEntry {
	var size uint32
	ret, _, _ := procGetAdaptersInfo.Call(0, uintptr(unsafe.Pointer(&size)))
	if ret != uintptr(windows.ERROR_BUFFER_OVERFLOW) || size == 0 {
		return nil
	}
	buf := make([]byte, size)
	ret, _, _ = procGetAdaptersInfo.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ret != 0 {
		return nil
	}
	var out []winAdapterEntry
	for cur := (*ipAdapterInfoPrefix)(unsafe.Pointer(&buf[0])); cur != nil; cur = cur.Next {
		addrLen := int(cur.AddressLength)
		if addrLen > len(cur.Address) {
			addrLen = len(cur.Address)
		}
		var addr []byte
		if addrLen > 0 {
			addr = append([]byte(nil), cur.Address[:addrLen]...)
		}
		desc := cur.Description[:]
		if i := bytes.IndexByte(desc, 0); i >= 0 {
			desc = desc[:i]
		}
		out = append(out, winAdapterEntry{
			name:        winCStr(cur.AdapterName[:]),
			description: append([]byte(nil), desc...),
			addr:        addr,
			index:       cur.Index,
			ifType:      cur.Type,
		})
	}
	runtime.KeepAlive(buf)
	return out
}

func winLoadExcludedNICs() map[string]bool {
	excluded := make(map[string]bool)
	// Exclude non-physical adapters (Characteristics & NCF_PHYSICAL == 0).
	if classKey, err := registry.OpenKey(registry.LOCAL_MACHINE, winNetClassKey, registry.READ); err == nil {
		if subkeys, err := classKey.ReadSubKeyNames(0); err == nil {
			for _, sub := range subkeys {
				k, err := registry.OpenKey(classKey, sub, registry.READ)
				if err != nil {
					continue
				}
				ch, _, err := k.GetIntegerValue("Characteristics")
				k.Close()
				if err == nil && (uint(ch)&winNCFPhysical) == 0 {
					if root := winReadLinkageRootDevice(winNetClassGUID + `\` + sub); root != "" {
						excluded[strings.ToUpper(root)] = true
					}
				}
			}
		}
		classKey.Close()
	}
	// Exclude USB network adapters.
	if usbKey, err := registry.OpenKey(registry.LOCAL_MACHINE, winUSBEnumKey, registry.READ); err == nil {
		if devs, err := usbKey.ReadSubKeyNames(0); err == nil {
			prefix := strings.ToUpper(winNetClassGUID) + `\`
			for _, dev := range devs {
				dk, err := registry.OpenKey(usbKey, dev, registry.READ)
				if err != nil {
					continue
				}
				insts, _ := dk.ReadSubKeyNames(0)
				for _, inst := range insts {
					ik, err := registry.OpenKey(dk, inst, registry.READ)
					if err != nil {
						continue
					}
					driver, _, err := ik.GetStringValue("Driver")
					ik.Close()
					if err == nil && strings.HasPrefix(strings.ToUpper(driver), prefix) {
						if root := winReadLinkageRootDevice(driver); root != "" {
							excluded[strings.ToUpper(root)] = true
						}
					}
				}
				dk.Close()
			}
		}
		usbKey.Close()
	}
	return excluded
}

func winReadLinkageRootDevice(driver string) string {
	path := `SYSTEM\CurrentControlSet\Control\Class\` + driver + `\Linkage`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ)
	if err != nil {
		return ""
	}
	defer k.Close()
	if vals, _, err := k.GetStringsValue("RootDevice"); err == nil && len(vals) > 0 {
		return vals[0]
	}
	if val, _, err := k.GetStringValue("RootDevice"); err == nil {
		return val
	}
	return ""
}

func winPhysicalMAC(adapters []winAdapterEntry, excluded map[string]bool) []byte {
	gbkLoopback := []byte{0xbb, 0xb7, 0xbb, 0xd8} // GBK "环回"
	bestHex := ""
	var bestAddr []byte
	for _, a := range adapters {
		if a.ifType != winAdapterTypeEthernet && a.ifType != winAdapterTypeIEEE80211 {
			continue
		}
		if len(a.addr) == 0 || excluded[strings.ToUpper(a.name)] {
			continue
		}
		if bytes.Contains(a.description, []byte("Loopback Adapter")) || bytes.Contains(a.description, gbkLoopback) {
			continue
		}
		h := strings.ToUpper(hex.EncodeToString(a.addr))
		if bestHex == "" || h < bestHex {
			bestHex = h
			bestAddr = a.addr
		}
	}
	return bestAddr
}

func winBestMAC(adapters []winAdapterEntry) []byte {
	var bestIdx uint32
	hasBest := false
	if ret, _, _ := procGetBestIf.Call(0, uintptr(unsafe.Pointer(&bestIdx))); ret == 0 {
		hasBest = true
	}
	var firstEth, lastEth []byte
	for _, a := range adapters {
		if len(a.addr) == 0 {
			continue
		}
		if a.ifType == winAdapterTypeEthernet {
			if firstEth == nil {
				firstEth = a.addr
			}
			lastEth = a.addr
		}
		if (!hasBest || a.index == bestIdx) && lastEth != nil {
			return lastEth
		}
	}
	return firstEth
}

func winVolumeSerial(root string) string {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return ""
	}
	var serial uint32
	if err := windows.GetVolumeInformation(p, nil, 0, &serial, nil, nil, nil, 0); err != nil {
		return ""
	}
	return winFormatVolumeSerial(serial)
}

func winFirstVolumeSerial() string {
	for letter := byte('C'); letter <= 'Y'; letter++ {
		if s := winVolumeSerial(string(letter) + `:\`); s != "" {
			return s
		}
	}
	return ""
}

func winHostName() string {
	var wsa windows.WSAData
	if windows.WSAStartup(0x0202, &wsa) == nil {
		defer windows.WSACleanup()
		var buf [256]byte
		if ret, _, _ := procGetHostName.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); ret == 0 {
			if name := winCStr(buf[:]); name != "" {
				return name
			}
		}
	}
	name, _ := os.Hostname()
	return name
}
