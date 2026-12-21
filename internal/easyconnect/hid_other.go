//go:build !darwin && !linux && !windows

package easyconnect

import "errors"

func collectDeviceIdentity() (DeviceIdentity, error) {
	return DeviceIdentity{}, errors.New("automatic EasyConnect hardware ID collection is not supported on this platform")
}
