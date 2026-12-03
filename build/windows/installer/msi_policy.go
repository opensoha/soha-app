//go:build windows

package main

import (
	"errors"
	"regexp"
	"strings"
)

var (
	versionName        = regexp.MustCompile(`^release-[0-9]+$`)
	productCodePattern = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
)

type msiOwner struct {
	ProductCode string
	Candidate   string
}

type msiTransaction struct {
	ProductCode   string
	PreviousOwner *msiOwner
	Ready         bool
}

func parseProductCode(raw string) (string, error) {
	code := strings.ToUpper(raw)
	if !validProductCode(code) {
		return "", errors.New("invalid MSI product code")
	}
	return code, nil
}

func validProductCode(code string) bool {
	return code != "{00000000-0000-0000-0000-000000000000}" && productCodePattern.MatchString(code)
}

func (owner *msiOwner) valid() bool {
	return owner == nil || validProductCode(owner.ProductCode) && versionName.MatchString(owner.Candidate)
}

func sameMSIOwner(first, second *msiOwner) bool {
	if first == nil || second == nil {
		return first == second
	}
	return *first == *second
}

func (msi msiTransaction) permitsOwner(owner *msiOwner, candidate string) bool {
	if sameMSIOwner(msi.PreviousOwner, owner) {
		return true
	}
	return msi.Ready && sameMSIOwner(owner, &msiOwner{ProductCode: msi.ProductCode, Candidate: candidate})
}
