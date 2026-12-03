//go:build linux

package endpointservice

import (
	"errors"
	"net"
)

func NewUIProcessPresence(config Config) (*UIProcessPresence, error) {
	if config.UIExecutable == "" && config.UICodeIdentity == "" {
		return nil, nil
	}
	executable, identity := LinuxManagedApp()
	if !config.ManagedOnboarding() || config.AllowedUserUID == nil || *config.AllowedUserUID == 0 ||
		config.UIExecutable != executable || config.UICodeIdentity != identity {
		return nil, errors.New("the Linux trusted UI requires managed package enrollment and an explicit UID")
	}
	if err := linuxEAPProtected(executable, false); err != nil {
		return nil, err
	}
	return &UIProcessPresence{verify: func(connection net.Conn) error {
		_, err := verifyLinuxOnboardingPeer(connection, *config.AllowedUserUID, executable)
		return err
	}}, nil
}
