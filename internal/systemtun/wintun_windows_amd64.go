package systemtun

import _ "embed"

//go:embed wintun/amd64.dll
var wintunDLL []byte
