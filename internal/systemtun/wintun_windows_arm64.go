package systemtun

import _ "embed"

//go:embed wintun/arm64.dll
var wintunDLL []byte
