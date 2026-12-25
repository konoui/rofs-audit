package probe

import _ "embed"

//go:embed audit_arm64.o
var object []byte
