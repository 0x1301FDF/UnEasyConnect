package easyconnect

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
)

var (
	resourceIDPattern    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	errResourceSelection = errors.New("VPN 资源筛选策略无效或不受支持")
	selectionSeparators  = strings.NewReplacer(".", "", "-", "", "_", "")
)

func validResourceID(id string) bool { return resourceIDPattern.MatchString(id) }

// Use this only to reject aliases, never to accept a control or match IDs.
func selectionKey(name string) string {
	return strings.ToLower(selectionSeparators.Replace(name))
}

// selectResources returns the original IDs skipped by the native InitRcs pass.
func selectResources(data []byte) (map[string]bool, error) {
	leaves, err := readSDLeaves(data)
	if err != nil {
		return nil, err
	}
	if len(leaves) == 0 {
		return nil, nil
	}
	global := leaves["Global"]
	ids := leaves["rclist"]["rclist"]
	// Policy.id and SDRedirectFile are opaque metadata in the observed
	// disabled layout. Neither is a resource ID or a file to open.
	_, redirect := global["SDRedirectFile"]
	if redirect || leaves["Policy"] != nil || leaves["DesktopFormat"] != nil {
		if global["enable"] != "0" || leaves["iplist"] == nil || leaves["rclist"] == nil {
			return nil, errResourceSelection
		}
	}
	switch global["enable"] {
	case "0":
		if ids != "" {
			return nil, errResourceSelection
		}
		return nil, nil
	case "1":
		if ids == "" {
			return nil, errResourceSelection
		}
		excluded := map[string]bool{}
		for id := range strings.SplitSeq(ids, ",") {
			if !validResourceID(id) {
				return nil, errResourceSelection
			}
			excluded[id] = true
		}
		return excluded, nil
	}
	return nil, errResourceSelection
}

// Check the entire document before using Global.enable. xml.Unmarshal alone
// would merge duplicate controls and ignore misplaced or unknown SD nodes.
func readSDLeaves(data []byte) (map[string]map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	var path []string
	var declaration, root, rcs, sd bool
	leaves := map[string]map[string]string{}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errResourceSelection
		}
		switch v := tok.(type) {
		case xml.StartElement:
			if len(path) >= 64 || v.Name.Space != "" {
				return nil, errResourceSelection
			}
			name := v.Name.Local
			attrs := make(map[string]string, len(v.Attr))
			for _, a := range v.Attr {
				_, duplicate := attrs[a.Name.Local]
				if duplicate || a.Name.Space != "" || a.Name.Local == "xmlns" {
					return nil, errResourceSelection
				}
				attrs[a.Name.Local] = a.Value
			}
			path = append(path, name)
			if len(path) >= 3 && path[1] == "SD" {
				if len(path) != 3 || leaves[name] != nil || !validSDLeaf(name, attrs) {
					return nil, errResourceSelection
				}
				leaves[name] = attrs
				continue
			}
			if len(path) == 1 && name != "Resource" {
				return nil, errResourceSelection
			}
			// Reject alternate spellings and locations of selection controls.
			switch selectionKey(name) {
			case "resource":
				if root || len(path) != 1 {
					return nil, errResourceSelection
				}
				root = true
			case "rcs":
				if rcs || len(path) != 2 || name != "Rcs" {
					return nil, errResourceSelection
				}
				rcs = true
			case "rc":
				if len(path) != 3 || path[1] != "Rcs" || name != "Rc" {
					return nil, errResourceSelection
				}
			case "sd":
				if sd || len(path) != 2 || name != "SD" || len(attrs) != 0 {
					return nil, errResourceSelection
				}
				sd = true
			case "global", "policy", "desktopformat", "internet", "iplist", "rclist":
				return nil, errResourceSelection
			}
			for key := range attrs {
				switch selectionKey(key) {
				case "rclist", "iplist", "sdredirectfile":
					return nil, errResourceSelection
				case "enable":
					if name == "Resource" || name == "Rcs" {
						return nil, errResourceSelection
					}
				}
			}
		case xml.EndElement:
			path = path[:len(path)-1]
		case xml.CharData:
			if (len(path) == 0 || len(path) >= 2 && path[1] == "SD") && len(bytes.Trim(v, " \t\r\n")) != 0 {
				return nil, errResourceSelection
			}
		case xml.ProcInst:
			if declaration || root || v.Target != "xml" {
				return nil, errResourceSelection
			}
			declaration = true
		case xml.Directive:
			return nil, errResourceSelection
		}
	}
	if !root || !rcs {
		return nil, errResourceSelection
	}
	return leaves, nil
}

func validSDLeaf(name string, attrs map[string]string) bool {
	switch name {
	case "Global":
		for k := range attrs {
			if k != "enable" && k != "SDRedirectFile" {
				return false
			}
		}
		return attrs["enable"] == "0" || attrs["enable"] == "1"
	case "iplist", "rclist":
		v, ok := attrs[name]
		return ok && len(attrs) == 1 && (name == "rclist" || v == "")
	case "Policy":
		_, ok := attrs["id"]
		return ok && len(attrs) == 1
	case "DesktopFormat":
		// Desktop settings stay on this leaf. Their values are opaque.
		for k := range attrs {
			switch k {
			case "safedesk", "com", "infrared", "bluetooth", "printer", "changedesk",
				"register_un_mon", "safedesk_local_transport", "rapp_in_safedesk":
			default:
				return false
			}
		}
		return true
	case "Internet":
		for k, v := range attrs {
			switch k {
			case "tempbuf", "history", "tables", "cookies":
				if v != "0" && v != "1" {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return false
}
