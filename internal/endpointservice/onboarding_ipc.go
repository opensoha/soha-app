package endpointservice

import (
	"context"
	"encoding/json"
	"errors"
)

func CallOnboardingIPC(ctx context.Context, action string, input OnboardingInput) (OnboardingReceipt, error) {
	if !isOnboardingAction(action) || !input.Binding.valid() {
		return OnboardingReceipt{}, errors.New("invalid endpoint onboarding IPC request")
	}
	conn, err := DialOnboardingIPC(ctx)
	if err != nil {
		return OnboardingReceipt{}, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	req := IPCRequest{Version: IPCVersion, RequestID: randomID(), Action: action, Onboarding: &input}
	raw, err := json.Marshal(req)
	if err != nil {
		return OnboardingReceipt{}, err
	}
	defer clear(raw)
	if err := writeIPCFrame(conn, raw); err != nil {
		return OnboardingReceipt{}, err
	}
	reply, err := readIPCFrame(conn)
	if err != nil {
		return OnboardingReceipt{}, err
	}
	var response IPCResponse
	if decodeStrict(reply, &response) != nil || response.Version != IPCVersion || response.RequestID != req.RequestID {
		return OnboardingReceipt{}, errors.New("invalid endpoint onboarding IPC response")
	}
	if !response.OK && response.ErrorCode != "" {
		return OnboardingReceipt{}, &IPCError{Code: response.ErrorCode, Message: response.ErrorMessage}
	}
	if !response.OK || response.Onboarding == nil {
		return OnboardingReceipt{}, errors.New("missing endpoint onboarding IPC receipt")
	}
	return *response.Onboarding, nil
}
