//go:build darwin && cgo

package main

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Foundation -framework ServiceManagement
#import <Foundation/Foundation.h>
#import <ServiceManagement/ServiceManagement.h>

static int soha_manage_daemon(int operation) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            SMAppService *service = [SMAppService daemonServiceWithPlistName:@"com.opensoha.network-service.managed.plist"];
            if (service == nil) return SMAppServiceStatusNotFound;
            SMAppServiceStatus previous = service.status;
            if (operation == 1) {
                if (previous == SMAppServiceStatusNotRegistered) {
                    NSError *error = nil;
                    if (![service registerAndReturnError:&error] &&
                        service.status != SMAppServiceStatusEnabled &&
                        service.status != SMAppServiceStatusRequiresApproval) return -1;
                }
                if (service.status == SMAppServiceStatusRequiresApproval)
                    [SMAppService openSystemSettingsLoginItems];
            } else if (operation == 2 && (previous == SMAppServiceStatusEnabled || previous == SMAppServiceStatusRequiresApproval)) {
                NSError *error = nil;
                if (![service unregisterAndReturnError:&error] &&
                    service.status != SMAppServiceStatusNotRegistered) return -1;
            }
            return (int)service.status;
        }
        return -2;
    }
}
*/
import "C"

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

const managedDarwinApp = "/Applications/soha-app.app"

func manageMacNetworkService(ctx context.Context, action string) (string, error) {
	if _, err := os.Lstat("/Library/LaunchDaemons/com.opensoha.network-service.plist"); err == nil {
		return "legacy", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	executable, err := os.Executable()
	if err != nil || executable != filepath.Join(managedDarwinApp, "Contents", "MacOS", "soha-app") {
		return "unavailable", nil
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil || resolved != executable {
		return "unavailable", nil
	}
	if action != "status" {
		if err := exec.Command("/usr/bin/codesign", "--verify", "--strict", "--deep", "-R",
			`anchor apple generic and identifier "com.opensoha.app"`, managedDarwinApp).Run(); err != nil {
			return "unavailable", nil
		}
	}
	var operation C.int
	switch action {
	case "enable":
		operation = 1
	case "disable":
		status := C.soha_manage_daemon(0)
		if status == C.SMAppServiceStatusEnabled || status == C.SMAppServiceStatusRequiresApproval {
			cleanupCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
			defer cancel()
			if err := endpointservice.DisableManagedEndpointIPC(cleanupCtx); err != nil {
				return "", err
			}
			if err := cleanupCtx.Err(); err != nil {
				return "", err
			}
			operation = 2
		}
	}
	switch C.soha_manage_daemon(operation) {
	case C.SMAppServiceStatusNotRegistered:
		return "not_registered", nil
	case C.SMAppServiceStatusEnabled:
		return "enabled", nil
	case C.SMAppServiceStatusRequiresApproval:
		return "requires_approval", nil
	case -1:
		return "", errors.New("macOS could not change network service authorization")
	default:
		return "unavailable", nil
	}
}
