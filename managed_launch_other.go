//go:build !darwin || !cgo

package main

import "context"

func manageMacNetworkService(context.Context, string) (string, error) { return "unavailable", nil }
