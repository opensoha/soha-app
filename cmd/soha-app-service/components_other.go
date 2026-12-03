//go:build darwin || linux

package main

import "github.com/opensoha/soha-app/internal/endpointservice"

func configureBundledComponents(*endpointservice.Config) error { return nil }
