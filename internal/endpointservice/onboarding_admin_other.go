//go:build !linux

package endpointservice

import "net"

func allowUnixAdminAdmissionCleanup(net.Conn) bool { return false }
