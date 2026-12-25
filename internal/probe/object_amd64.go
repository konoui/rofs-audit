package probe

import _ "embed"

//go:embed audit_amd64.o
var object []byte
