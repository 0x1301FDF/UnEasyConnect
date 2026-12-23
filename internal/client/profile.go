package client

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ProfileFile keeps a revision so a stale editor cannot silently replace an external edit.
type ProfileFile struct {
	Profile
	Path     string
	revision [32]byte
}

func OpenProfile(path string) (ProfileFile, error) {
	var file ProfileFile
	data, err := os.ReadFile(path)
	if err != nil {
		return file, err
	}
	// Templates with blank credentials are editable.
	cfg, err := parseCommandConfig(data, path, "probe", "", false)
	if err != nil {
		return file, err
	}
	if err = yaml.Unmarshal(data, &file.Profile); err != nil {
		return file, err
	}
	file.normalize(cfg)
	file.Path = path
	file.revision = sha256.Sum256(data)
	return file, nil
}

func (file *ProfileFile) normalize(cfg Config) {
	file.VPN.TOTPSecret = cfg.TOTPSecret
	if ec := file.VPN.EasyConnect; ec != nil {
		ec.TOTPSecret = ""
	}
	// A validated profile with an empty HID block uses automatic detection.
	if ec := file.VPN.EasyConnect; ec != nil && ec.HID != nil && strings.TrimSpace(ec.HID.ID) == "" {
		ec.HID = nil
	}
}

func (f *ProfileFile) Save(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("请填写配置文件的绝对路径")
	}
	if ext := strings.ToLower(filepath.Ext(path)); ext != ".yaml" && ext != ".yml" {
		return errors.New("配置文件名须以 .yaml 或 .yml 结尾")
	}
	data, err := yaml.Marshal(f.Profile)
	if err != nil {
		return err
	}
	if _, err = parseCommandConfig(data, path, "", "", false); err != nil {
		return err
	}
	return f.writeProfile(path, data)
}

func (f *ProfileFile) writeProfile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".uneasyconnect-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if path != f.Path {
		if err = os.Link(tmp.Name(), path); errors.Is(err, os.ErrExist) {
			return errors.New("文件已存在，请先打开配置或更换文件名")
		}
	} else {
		info, e := os.Lstat(path)
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() {
			return errors.New("请选择普通配置文件")
		}
		original, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if sha256.Sum256(original) != f.revision {
			return errors.New("配置文件已修改，请重新打开后再保存")
		}
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return err
	}
	f.Path = path
	f.revision = sha256.Sum256(data)
	return nil
}

// ResolvePaths keeps relative certificate references usable when importing a profile.
func (f *ProfileFile) ResolvePaths() {
	resolve := func(path *string) {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(filepath.Dir(f.Path), *path)
		}
	}
	if !strings.HasPrefix(f.Connection.SSH.ConfigFile, "~/") {
		resolve(&f.Connection.SSH.ConfigFile)
	}
	resolve(&f.Connection.TLS.CA)
	if ec := f.VPN.EasyConnect; ec != nil {
		resolve(&ec.Certificate.Cert)
		resolve(&ec.Certificate.Key)
	}
}
