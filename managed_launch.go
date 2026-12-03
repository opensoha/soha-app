package main

import "net/http"

func handleNetworkServiceAuthorization(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if !validateHostMutation(writer, request) {
		return
	}
	var input struct {
		Action string `json:"action"`
	}
	if decodeRequestJSON(request, &input) != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request", "Network service action is invalid")
		return
	}
	switch input.Action {
	case "status", "enable", "disable":
	default:
		writeError(writer, http.StatusBadRequest, "invalid_request", "Network service action is invalid")
		return
	}
	state, err := manageMacNetworkService(request.Context(), input.Action)
	if err != nil {
		writeError(writer, http.StatusConflict, "network_service_authorization_failed", "macOS could not change network service authorization")
		return
	}
	writeData(writer, http.StatusOK, struct {
		State string `json:"state"`
	}{state})
}
