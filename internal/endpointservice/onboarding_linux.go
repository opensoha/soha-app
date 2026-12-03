//go:build linux

package endpointservice

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func LinuxManagedApp() (executable, codeIdentity string) {
	return "/usr/local/bin/soha-app", "linux:package"
}

func verifyLinuxOnboardingPeer(connection net.Conn, uid uint32, executable string) (onboardingPeer, error) {
	peer, ok := connection.(*net.UnixConn)
	if !ok || uid == 0 {
		return onboardingPeer{}, errors.New("the Linux onboarding socket requires a selected user")
	}
	control, err := peer.SyscallConn()
	if err != nil {
		return onboardingPeer{}, err
	}
	var credentials *unix.Ucred
	var socketErr error
	if err := control.Control(func(fd uintptr) {
		credentials, socketErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || socketErr != nil || credentials == nil || credentials.Uid != uid || credentials.Pid < 1 {
		return onboardingPeer{}, errors.New("the Linux onboarding peer is not the selected desktop user")
	}
	if err := linuxEAPProtected(executable, false); err != nil {
		return onboardingPeer{}, err
	}
	installed, err := os.Lstat(executable)
	if err != nil || !installed.Mode().IsRegular() || installed.Mode().Perm()&0o111 == 0 {
		return onboardingPeer{}, errors.New("the installed Soha executable is required for Linux onboarding")
	}
	// Keep the process directory open. A PID recycled after exit cannot change
	// an already open procfs directory into the successor's directory.
	process, err := os.Open(fmt.Sprintf("/proc/%d", credentials.Pid))
	if err != nil {
		return onboardingPeer{}, err
	}
	defer func() { _ = process.Close() }()
	fd, err := unix.Openat(int(process.Fd()), "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return onboardingPeer{}, err
	}
	image := os.NewFile(uintptr(fd), "process executable")
	defer func() { _ = image.Close() }()
	running, err := image.Stat()
	after, pathErr := os.Lstat(executable)
	if err != nil || pathErr != nil || !os.SameFile(installed, running) || !os.SameFile(installed, after) {
		return onboardingPeer{}, errors.New("the Linux onboarding peer did not execute the installed Soha package")
	}
	return onboardingPeer{uid: uid, executable: executable}, nil
}

func allowUnixAdminAdmissionCleanup(connection net.Conn) bool {
	peer, ok := connection.(*net.UnixConn)
	if !ok {
		return false
	}
	uid, err := linuxPeerUID(peer)
	return err == nil && uid == 0
}
