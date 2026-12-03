import type {
	AdmissionAction,
	AdmissionInput,
	AdmissionStatus,
  ConnectionCheck,
  HostState,
  MihomoAppStatus,
  NetworkConnectInput,
  NetworkLinkStatus,
  NetworkServiceStatus,
  SoftwareListResponse,
  SoftwareTaskResponse,
  UpdateStatus,
} from "@/types";

interface DataEnvelope<T> {
  data: T;
}

interface ErrorEnvelope {
  error?: { code?: string; message?: string };
}

interface PreparedSwitch {
  activationToken: string;
  connection: ConnectionCheck;
}

export const wailsRequestBodyHeader = "X-Soha-App-Body";

export class HostError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly requestId?: string,
  ) {
    super(message);
    this.name = "HostError";
  }
}

export function getHostState(): Promise<HostState> {
  return hostRequest<HostState>("/app/v1/state");
}

export function savePersonalDataExport(
  input: { assistantId: string; environmentVersion: number },
  accessToken: string | null,
  signal: AbortSignal,
): Promise<{ status: "saved" | "canceled" }> {
  const request = jsonRequest(input);
  return hostRequest("/app/v1/personal-data/export", {
    ...request,
    headers: {
      ...request.headers,
      ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
    },
    signal,
  });
}

export function getNetworkStatus(): Promise<NetworkServiceStatus> {
  return hostRequest<NetworkServiceStatus>("/app/v1/network/status", {}, false);
}

export function macNetworkService(action: "status" | "enable" | "disable") {
  return hostRequest<{ state: "unavailable" | "not_registered" | "requires_approval" | "enabled" | "legacy" }>(
    "/app/v1/network/service-authorization", jsonRequest({ action }),
  );
}

export type EndpointOnboardingStatus = {
  state: "awaiting_enrollment" | "working" | "pending" | "approved" | "issued" | "enrolled" | "expired" | "revoked" | "removed" | "conflict" | "rejected" | "offline" | "unavailable" | "recovery_required";
  code?: string;
};

export function endpointOnboarding(action: "sync" | "remove" | "restart" | "handoff", accessToken: string, signal?: AbortSignal): Promise<EndpointOnboardingStatus> {
  return hostRequest("/app/v1/network/onboarding", {
    ...bearerRequest(accessToken, jsonRequest({ action })),
    signal,
  });
}

export function getNetworkLinkStatus(): Promise<NetworkLinkStatus> {
  return hostRequest<NetworkLinkStatus>("/app/v1/network/link", {}, false);
}

export function getAdmissionStatus(): Promise<AdmissionStatus> {
  return hostRequest<AdmissionStatus>("/app/v1/network/admission", {}, false);
}

export function runAdmissionAction(action: AdmissionAction, input?: AdmissionInput): Promise<AdmissionStatus> {
  return hostRequest<AdmissionStatus>(
    action === "remove" ? "/app/v1/network/admission" : `/app/v1/network/admission/${action}`,
    { ...jsonRequest(input ?? {}), method: action === "remove" ? "DELETE" : "POST" },
    false,
  );
}

export function connectNetwork(
  input: NetworkConnectInput,
): Promise<NetworkServiceStatus> {
  return hostRequest<NetworkServiceStatus>(
    "/app/v1/network/connect",
    jsonRequest(input),
    false,
  );
}

export function disconnectNetwork(): Promise<NetworkServiceStatus> {
  return hostRequest<NetworkServiceStatus>(
    "/app/v1/network/disconnect",
    jsonRequest({}),
    false,
  );
}

export function getMihomoAppStatus(): Promise<MihomoAppStatus> {
  return hostRequest<MihomoAppStatus>("/app/v1/network/mihomo", {}, false);
}

export function configureMihomoApp(
  subscriptionUrl: string,
): Promise<MihomoAppStatus> {
  return hostRequest<MihomoAppStatus>(
    "/app/v1/network/mihomo",
    {
      ...jsonRequest({ subscriptionUrl }),
      method: "PUT",
    },
    false,
  );
}

export function selectMihomoApp(
  selectedProxy: string,
): Promise<MihomoAppStatus> {
  return hostRequest<MihomoAppStatus>(
    "/app/v1/network/mihomo/selection",
    {
      ...jsonRequest({ selectedProxy }),
      method: "PUT",
    },
    false,
  );
}

export function refreshMihomoApp(): Promise<MihomoAppStatus> {
  return hostRequest<MihomoAppStatus>(
    "/app/v1/network/mihomo/refresh",
    jsonRequest({}),
    false,
  );
}

export function clearMihomoApp(): Promise<MihomoAppStatus> {
  return hostRequest<MihomoAppStatus>(
    "/app/v1/network/mihomo",
    { method: "DELETE" },
    false,
  );
}

export function checkServer(serverUrl: string): Promise<ConnectionCheck> {
  return hostRequest<ConnectionCheck>(
    "/app/v1/connections/check",
    jsonRequest({ serverUrl }),
  );
}

export async function prepareServerSwitch(
  serverUrl: string,
  accessToken?: string,
): Promise<PreparedSwitch> {
  const request = jsonRequest({ serverUrl });
  if (accessToken)
    request.headers = {
      ...request.headers,
      Authorization: `Bearer ${accessToken}`,
    };
  return hostRequest<PreparedSwitch>("/app/v1/connections/switch", request);
}

export function activateServerSwitch(
  activationToken: string,
): Promise<HostState> {
  return hostRequest<HostState>(
    "/app/v1/connections/activate",
    jsonRequest({ activationToken }),
  );
}

export function configureServer(serverUrl: string): Promise<HostState> {
  return hostRequest<HostState>(
    "/app/v1/connections/configure",
    jsonRequest({ serverUrl }),
  );
}

export function resetServerConfiguration(): Promise<HostState> {
  return hostRequest<HostState>(
    "/app/v1/connections/reset",
    jsonRequest({}),
  );
}

export function retryHostedAllocation(): Promise<HostState> {
  return hostRequest<HostState>(
    "/app/v1/hosted-allocation/retry",
    jsonRequest({}),
  );
}

export function clearHostSession(): Promise<void> {
  return hostRequest("/app/v1/session/clear", jsonRequest({})).then(
    () => undefined,
  );
}

export function openLogDirectory(): Promise<void> {
  return hostRequest("/app/v1/logs/open", jsonRequest({})).then(
    () => undefined,
  );
}

export function getUpdateStatus(): Promise<UpdateStatus> {
  return hostRequest<UpdateStatus>("/app/v1/updates/status", {}, false);
}

export function checkForUpdates(): Promise<UpdateStatus> {
  return hostRequest<UpdateStatus>(
    "/app/v1/updates/check",
    jsonRequest({}),
    false,
  );
}

export function installUpdate(): Promise<UpdateStatus> {
  return hostRequest<UpdateStatus>(
    "/app/v1/updates/install",
    jsonRequest({}),
    false,
  );
}

export function listSoftware(
  accessToken: string,
): Promise<SoftwareListResponse> {
  return hostRequest<SoftwareListResponse>(
    "/app/v1/software",
    bearerRequest(accessToken),
    false,
  );
}

export function installSoftware(
  softwareId: string,
  accessToken: string,
): Promise<SoftwareTaskResponse> {
  return hostRequest<SoftwareTaskResponse>(
    `/app/v1/software/${encodeURIComponent(softwareId)}/install`,
    bearerRequest(accessToken, jsonRequest({})),
    false,
  );
}

export function getSoftwareTask(taskId: string): Promise<SoftwareTaskResponse> {
  return hostRequest<SoftwareTaskResponse>(
    `/app/v1/software/tasks/${encodeURIComponent(taskId)}`,
    {},
    false,
  );
}

export function openBrowserURL(url: string): Promise<void> {
  const demoOrigin = "http://127.0.0.1:18113";
  if (window.location.origin === demoOrigin) {
    const target = new URL(url, demoOrigin);
    if (target.origin !== demoOrigin || !/^\/auth\/browser-handoff\/[A-Za-z0-9_-]+$/.test(target.pathname) || target.search || target.hash || target.username || target.password) {
      return Promise.reject(new HostError(400, "invalid_demo_handoff", "Invalid Task112 browser demo handoff"));
    }
    window.location.assign(target.href);
    return Promise.resolve();
  }
  return hostRequest("/app/v1/browser/open", jsonRequest({ url })).then(
    () => undefined,
  );
}

export function startDesktopAuth(
  providerId: string,
  signal: AbortSignal,
): Promise<unknown> {
  return hostRequest<unknown>("/app/v1/auth/desktop/start", {
    ...jsonRequest({ providerId }),
    signal,
  });
}

function jsonRequest(body: object): RequestInit {
  const payload = JSON.stringify(body);
  return {
    method: "POST",
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      [wailsRequestBodyHeader]: encodeURIComponent(payload),
    },
  };
}

function bearerRequest(
  accessToken: string,
  init: RequestInit = {},
): RequestInit {
  return {
    ...init,
    headers: { ...init.headers, Authorization: `Bearer ${accessToken}` },
  };
}

async function hostRequest<T>(
  path: string,
  init: RequestInit = {},
  expectsDataEnvelope = true,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, { credentials: "include", ...init });
  } catch (error) {
    if (init.signal?.aborted) throw error;
    throw new HostError(0, "host_unavailable", "Soha App host is unavailable");
  }

  const payload = (await response.json().catch(() => null)) as
    DataEnvelope<T> | ErrorEnvelope | T | null;
  const envelope = payload as (DataEnvelope<T> & ErrorEnvelope) | null;
  if (!response.ok) {
    const error = envelope?.error;
    throw new HostError(
      response.status,
      error?.code || "host_request_failed",
      error?.message || "Soha App host request failed",
      response.headers.get("X-Request-ID") || undefined,
    );
  }
  if (
    !payload ||
    typeof payload !== "object" ||
    (expectsDataEnvelope && !("data" in payload))
  ) {
    throw new HostError(
      response.status,
      "host_contract_mismatch",
      "Invalid Soha App host response",
      response.headers.get("X-Request-ID") || undefined,
    );
  }
  return expectsDataEnvelope ? envelope!.data : (payload as T);
}

export function proxyStatus(): Promise<import('@/types').ProxyWorkbench> {
  return hostRequest('/app/v1/network/proxy', {}, false);
}
export function proxyAction(input: import('@/types').ProxyAction): Promise<import('@/types').ProxyWorkbench> {
  return hostRequest('/app/v1/network/proxy/actions', jsonRequest(input), false);
}
export function proxyRules(input: import('@/types').ProxyRulesInput): Promise<import('@/types').ProxyWorkbench> {
  return hostRequest('/app/v1/network/proxy/rules', { ...jsonRequest(input), method: 'PUT' }, false);
}

export function getLocalProxyInterception(): Promise<import('@/types').LocalProxyInterceptionStatus> {
  return hostRequest('/app/v1/network/proxy/interception', {}, false);
}
export function setLocalProxyInterception(input: import('@/types').LocalProxyInterceptionIntent): Promise<import('@/types').LocalProxyInterceptionStatus> {
  return hostRequest('/app/v1/network/proxy/interception', jsonRequest(input), false);
}

export function runNetworkDoctor(): Promise<import('@/types').NetworkDoctorReport> {
  return hostRequest('/app/v1/network/doctor', {}, false);
}

export function healNetworkDoctor(): Promise<import('@/types').NetworkDoctorHealReport> {
  return hostRequest('/app/v1/network/doctor/heal', jsonRequest({}), false);
}

export function exportNetworkDoctor(saveToDisk = true): Promise<import('@/types').NetworkDoctorExportResult> {
  return hostRequest('/app/v1/network/doctor/export', jsonRequest({ saveToDisk }), false);
}

export function previewMeshWorkspace(): Promise<
  { status: "canceled" } | { status: "preview"; files: number; directories: number; truncated: boolean }
> {
  return hostRequest("/app/v1/assistant-mesh/workspace-summary", jsonRequest({}));
}

export function openMeshInboxWindow(): Promise<{ status: "opened" }> {
  return hostRequest("/app/v1/assistant-mesh/open-inbox", jsonRequest({}));
}

export type MeshNativeAction = "device" | "execute" | "preview" | "deliver";
export type MeshNativeInput = { id?: string; mode?: "preview" | "direct" };
export type MeshNativeReceipt = {
  state: "registered" | "canceled" | "completed" | "awaiting_confirmation" | "failed" | "unavailable";
  preview?: string;
};

export function requestMeshNativeAction(
  action: MeshNativeAction,
  input: MeshNativeInput,
  token: string,
): Promise<MeshNativeReceipt> {
  return hostRequest(`/app/v1/assistant-mesh/delegation-${action}`, bearerRequest(token, jsonRequest(input)));
}
