import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { App as AntApp, ConfigProvider } from "antd";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { DesktopApp } from "@/app";
import {
  ApiError,
  invalidateServerRequests,
  changePassword,
  getAnnouncementInbox,
  getAuthProviders,
  getBootstrap,
  getLoginOptions,
  getNetworkAdmissionChoices,
  getVPNConnectionOptions,
  getVPNCurrentConnection,
  createVPNIntent,
  getPortalBootstrap,
  getProfile,
  listPortalInboxItems,
  decidePortalInboxItem,
  loginWithProvider,
  loginWithPassword,
  logoutServer,
  markAnnouncementRead,
  registerEndpointDevice,
  restoreSession,
  setSessionListener,
  updateProfile,
} from "@/api";
import {
  HostError,
  proxyStatus,
  proxyAction,
  proxyRules,
  getLocalProxyInterception,
  setLocalProxyInterception,
  activateServerSwitch,
  checkForUpdates,
  checkServer,
  clearMihomoApp,
  clearHostSession,
  configureServer,
  configureMihomoApp,
  connectNetwork,
  disconnectNetwork,
  endpointOnboarding,
  getHostState,
  getMihomoAppStatus,
  getNetworkLinkStatus,
  getNetworkStatus,
  getAdmissionStatus,
  runAdmissionAction,
  getSoftwareTask,
  getUpdateStatus,
  installSoftware,
  installUpdate,
  listSoftware,
  macNetworkService,
  openBrowserURL,
  prepareServerSwitch,
  retryHostedAllocation,
  refreshMihomoApp,
  selectMihomoApp,
} from "@/native/host";
import { useAppStore } from "@/store";
import type { HostState, ProxyWorkbench, LocalProxyInterceptionStatus } from "@/types";

vi.mock("@/native/host", () => ({
  HostError: class HostError extends Error {
    constructor(
      readonly status: number,
      readonly code: string,
      message: string,
      readonly requestId?: string,
    ) {
      super(message);
    }
  },
  getHostState: vi.fn().mockResolvedValue({
    serverUrl: "https://soha.example.com",
    configurationSource: "saved",
    managedByEnvironment: false,
    app: {
      name: "Soha",
      version: "test",
      platform: "darwin",
      arch: "arm64",
      deviceId: "endpoint-mac-1",
      hostname: "macbook.local",
      deviceType: "laptop",
      reportedFacts: {
        osName: "macOS",
        architecture: "arm64",
        agentVersion: "test",
        collectedAt: "2026-09-03T09:00:00Z",
        networkInterfaces: [
          {
            name: "en0",
            displayName: "Wi-Fi",
            kind: "physical",
            status: "up",
            macAddress: "00:11:22:33:44:55",
            ipv4Addresses: ["192.0.2.10"],
            ipv6Addresses: [],
            dnsServers: ["192.0.2.53"],
          },
        ],
      },
      logDirectory: "/tmp/logs",
      updateSupported: false,
    },
  }),
  checkServer: vi.fn().mockResolvedValue({
    status: "online",
    serverUrl: "https://soha.example.com",
  }),
  checkForUpdates: vi.fn(),
  getUpdateStatus: vi.fn(),
  installUpdate: vi.fn(),
  clearHostSession: vi.fn().mockResolvedValue(undefined),
  getNetworkStatus: vi.fn(),
  endpointOnboarding: vi.fn(),
  macNetworkService: vi.fn().mockResolvedValue({ state: "legacy" }),
  getNetworkLinkStatus: vi.fn(),
  getAdmissionStatus: vi.fn(),
  runAdmissionAction: vi.fn(),
  connectNetwork: vi.fn(),
  disconnectNetwork: vi.fn(),
  proxyStatus: vi.fn(),
  proxyAction: vi.fn(),
  proxyRules: vi.fn(),
  getLocalProxyInterception: vi.fn(),
  setLocalProxyInterception: vi.fn(),
  getMihomoAppStatus: vi.fn(),
  configureMihomoApp: vi.fn(),
  selectMihomoApp: vi.fn(),
  refreshMihomoApp: vi.fn(),
  clearMihomoApp: vi.fn(),
  prepareServerSwitch: vi.fn(),
  activateServerSwitch: vi.fn(),
  configureServer: vi.fn(),
  resetServerConfiguration: vi.fn(),
  retryHostedAllocation: vi.fn(),
  openLogDirectory: vi.fn(),
  listSoftware: vi.fn(),
  installSoftware: vi.fn(),
  getSoftwareTask: vi.fn(),
  openBrowserURL: vi.fn(),
}));

vi.mock("@/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/api")>();
  const user = {
    userId: "user-1",
    userName: "admin",
    email: "admin@soha.local",
    roles: [],
    teams: [],
    projects: [],
    tags: [],
  };
  return {
    ...actual,
    ApiError: class ApiError extends Error {
      constructor(
        readonly status: number,
        readonly code: string,
        message: string,
        readonly requestId?: string,
      ) {
        super(message);
      }
    },
    setAccessToken: vi.fn(),
    invalidateServerRequests: vi.fn(),
    setSessionListener: vi.fn(),
    restoreSession: vi
      .fn()
      .mockResolvedValue({ accessToken: "access-token", user }),
    getBootstrap: vi.fn().mockResolvedValue({
      user,
      currentUser: user,
      permissionSnapshot: { permissionKeys: [] },
      branding: {},
    }),
    getAnnouncementInbox: vi
      .fn()
      .mockResolvedValue({ items: [], unreadCount: 0 }),
    getLoginOptions: vi.fn(),
    getNetworkAdmissionChoices: vi.fn(),
 getVPNConnectionOptions: vi.fn(),
 getVPNCurrentConnection: vi.fn(),
 createVPNIntent: vi.fn(),
    getAuthProviders: vi.fn(),
    loginWithProvider: vi.fn(),
    loginWithPassword: vi.fn(),
    logoutServer: vi.fn(),
    markAnnouncementRead: vi.fn(),
    registerEndpointDevice: vi.fn(),
    getProfile: vi.fn(),
    updateProfile: vi.fn(),
    changePassword: vi.fn(),
    getPortalApplication: vi.fn(),
    getPortalBootstrap: vi.fn(),
    listPortalInboxItems: vi.fn().mockResolvedValue({
      items: [],
      counts: {
        totalActionable: 0,
        submittedPending: 0,
        delivery: 0,
        appHosting: 0,
        networkAccess: 0,
        heya: 0,
        aiGateway: 0,
      },
      degradedSources: [],
    }),
    decidePortalInboxItem: vi.fn(),
    getPortalColleagueApps: vi
      .fn()
      .mockResolvedValue({ items: [], authors: [], myAppsCount: 0, total: 0 }),
    searchAppHostingAudience: vi
      .fn()
      .mockResolvedValue({ users: [], teams: [] }),
    listMyHostedApps: vi.fn().mockResolvedValue([]),
    deployWorkspaceHostedApp: vi.fn(),
    launchPortalApplication: vi.fn(),
    setPortalFavorite: vi.fn(),
  };
});

let container: HTMLDivElement;
let root: Root;

const principal = {
  userId: "user-1",
  userName: "admin",
  email: "admin@soha.local",
  roles: [],
  teams: [],
  projects: [],
  tags: [],
};

const hostState: HostState = {
  serverUrl: "https://soha.example.com",
  configurationSource: "saved" as const,
  managedByEnvironment: false,
  app: {
    name: "Soha",
    version: "test",
    platform: "darwin",
    arch: "arm64",
    deviceId: "endpoint-mac-1",
    hostname: "macbook.local",
    deviceType: "laptop",
    reportedFacts: {
      osName: "macOS",
      architecture: "arm64",
      agentVersion: "test",
      collectedAt: "2026-09-03T09:00:00Z",
      networkInterfaces: [
        {
          name: "en0",
          displayName: "Wi-Fi",
          kind: "physical",
          status: "up",
          macAddress: "00:11:22:33:44:55",
          ipv4Addresses: ["192.0.2.10"],
          ipv6Addresses: [],
          dnsServers: ["192.0.2.53"],
        },
      ],
    },
    logDirectory: "/tmp/logs",
    updateSupported: false,
  },
};

const softwarePackage = {
  id: "soha-agent",
  name: "Soha Agent",
  description: "组织批准的桌面代理",
  publisher: "OpenSoha",
  category: "Developer Tools",
  version: "1.2.3",
  size: 12_345_678,
};

const queuedSoftwareTask = {
  id: "task-1",
  softwareId: softwarePackage.id,
  name: softwarePackage.name,
  state: "queued" as const,
  progress: 0,
  message: "等待下载",
};

beforeAll(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

const disabledUpdateStatus = {
  supported: false,
  installMode: "disabled" as const,
  state: "unconfigured" as const,
  currentVersion: "0.2.0",
};

const disconnectedNetworkStatus = {
  state: "disconnected" as const,
  runtimeId: "endpoint-1",
  deviceId: "device-1",
  configurationVersion: 0,
  policyVersion: 0,
  uptimeSeconds: 10,
};

const availableUpdateStatus = {
  supported: true,
  installMode: "self" as const,
  state: "available" as const,
  currentVersion: "0.2.0",
  availableVersion: "0.2.1",
  downloadMode: "delta" as const,
  releaseURL: "https://github.com/opensoha/soha-app/releases/tag/v0.2.1",
};

const proxyWorkbench: ProxyWorkbench = {
  engine: "mihomo", mode: "app_subscription", deliveryMode: "mapped_nodes",
  profileId: "mihomo-1", bundleId: "bundle-1", revision: 1, orgRevision: 1, personalRevision: 1,
  state: "inactive",
  process: { ownership: "soha_owned", state: "stopped", processEpoch: "test-process", desiredRunning: false },
  capabilities: [], nodes: [], groups: [],
  rules: { orgRevision: 1, personalRevision: 1, rules: [], effectiveRules: [], conflicts: [] },
  maskedRules: [],
  traffic: { processEpoch: "test-process", observedAt: "2026-11-08T00:00:00Z", uploadTotal: 0, downloadTotal: 0, uploadBytesPerSecond: null, downloadBytesPerSecond: null, state: "unavailable" },
  connections: { processEpoch: "test-process", observedAt: "2026-11-08T00:00:00Z", totalActive: 0, returnedCount: 0, truncated: false, items: [] },
  logs: [], diagnostics: [], dns: [],
};
const inactiveInterception: LocalProxyInterceptionStatus = {
  generation: 0, desiredSystemProxy: false, desiredTUN: false, systemProxy: false, tun: false,
  state: "inactive", cleanupPending: false, observedAt: "2026-11-08T00:00:00Z",
  capabilities: { systemProxy: false, tun: false, reasonCode: "native_interception_not_configured" },
  impact: { ipv4: false, ipv6: false, dns: false },
};

const bootstrap = {
  user: principal,
  currentUser: principal,
  permissionSnapshot: { permissionKeys: [] },
  branding: {},
};

describe("desktop app", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getHostState).mockResolvedValue(hostState);
    vi.mocked(checkServer).mockResolvedValue({
      status: "online",
      serverUrl: "https://soha.example.com",
    });
    vi.mocked(getUpdateStatus).mockResolvedValue(disabledUpdateStatus);
    vi.mocked(checkForUpdates).mockResolvedValue(disabledUpdateStatus);
    vi.mocked(installUpdate).mockResolvedValue(disabledUpdateStatus);
    vi.mocked(openBrowserURL).mockResolvedValue(undefined);
    vi.mocked(listSoftware).mockResolvedValue({ items: [] });
    vi.mocked(installSoftware).mockResolvedValue({ task: queuedSoftwareTask });
    vi.mocked(getSoftwareTask).mockResolvedValue({
      task: {
        ...queuedSoftwareTask,
        state: "completed",
        progress: 100,
        message: "安装器已打开",
      },
    });
    vi.mocked(clearHostSession).mockResolvedValue(undefined);
    vi.mocked(getVPNConnectionOptions).mockResolvedValue([]);
    vi.mocked(getVPNCurrentConnection).mockResolvedValue(null);
    vi.mocked(createVPNIntent).mockResolvedValue({intentId:"intent-1",token:"opaque-token",expiresAt:"2099-01-01T00:00:00Z"});
    vi.mocked(getNetworkStatus).mockResolvedValue(disconnectedNetworkStatus);
    vi.mocked(endpointOnboarding).mockResolvedValue({state: "unavailable"});
    vi.mocked(getAdmissionStatus).mockResolvedValue({ supported: false, profiles: [], adapters: [] });
    vi.mocked(getNetworkLinkStatus).mockResolvedValue({
      connected: true,
      medium: "wifi",
      interfaceName: "en0",
      ipAddress: "192.0.2.10",
      gateway: "192.0.2.1",
      dnsServers: ["192.0.2.53"],
    });
    vi.mocked(connectNetwork).mockResolvedValue({
      ...disconnectedNetworkStatus,
      state: "connected",
      siteId: "site-1",
      networkSpaceId: "space-1",
      sessionId: "session-1",
    });
    vi.mocked(disconnectNetwork).mockResolvedValue(disconnectedNetworkStatus);
    vi.mocked(proxyStatus).mockResolvedValue(proxyWorkbench);
    vi.mocked(proxyAction).mockResolvedValue(proxyWorkbench);
    vi.mocked(proxyRules).mockResolvedValue(proxyWorkbench);
    vi.mocked(getLocalProxyInterception).mockResolvedValue(inactiveInterception);
    vi.mocked(setLocalProxyInterception).mockResolvedValue(inactiveInterception);
    vi.mocked(getMihomoAppStatus).mockResolvedValue({
      mode: "app_subscription",
      profileId: "mihomo-1",
      profileRevision: 1,
      configured: false,
      proxies: [],
    });
    vi.mocked(configureMihomoApp).mockResolvedValue({
      mode: "app_subscription",
      profileId: "mihomo-1",
      profileRevision: 1,
      configured: true,
      selectedProxy: "edge-a",
      proxies: ["edge-a"],
    });
    vi.mocked(selectMihomoApp).mockResolvedValue({
      mode: "app_subscription",
      profileId: "mihomo-1",
      profileRevision: 1,
      configured: true,
      selectedProxy: "edge-a",
      proxies: ["edge-a"],
    });
    vi.mocked(refreshMihomoApp).mockResolvedValue({
      mode: "app_subscription",
      profileId: "mihomo-1",
      profileRevision: 1,
      configured: true,
      selectedProxy: "edge-a",
      proxies: ["edge-a"],
    });
    vi.mocked(clearMihomoApp).mockResolvedValue({
      mode: "app_subscription",
      profileId: "mihomo-1",
      profileRevision: 1,
      configured: false,
      proxies: [],
    });
    vi.mocked(restoreSession).mockResolvedValue({
      accessToken: "access-token",
      user: principal,
    });
    vi.mocked(getBootstrap).mockResolvedValue(bootstrap);
    vi.mocked(getAnnouncementInbox).mockResolvedValue({
      items: [],
      unreadCount: 0,
    });
    vi.mocked(listPortalInboxItems).mockResolvedValue({
      items: [],
      counts: {
        totalActionable: 0,
        submittedPending: 0,
        delivery: 0,
        appHosting: 0,
        networkAccess: 0,
        heya: 0,
        aiGateway: 0,
      },
      degradedSources: [],
    });
    vi.mocked(decidePortalInboxItem).mockReset();
    vi.mocked(getLoginOptions).mockResolvedValue({
      localPasswordLoginEnabled: true,
      verification: { sliderEnabled: false },
    });
    vi.mocked(getAuthProviders).mockResolvedValue([]);
    vi.mocked(getNetworkAdmissionChoices).mockResolvedValue({ items: [
      {
        siteId: "site-1",
        siteName: "上海总部",
        accessMedium: "wifi",
        ssid: "Soha-Staff",
        authentication: "radius_802_1x", // gitleaks:allow -- public protocol enum
        accessProfile: "full",
        policyVersion: 7,
      },
      {
        siteId: "site-1",
        siteName: "上海总部",
        accessMedium: "wired",
        authentication: "radius_802_1x", // gitleaks:allow -- public protocol enum
        accessProfile: "full",
        policyVersion: 7,
      },
    ], bootstrapNetworks: [] });
    vi.mocked(loginWithPassword).mockResolvedValue({
      accessToken: "password-token",
      user: principal,
    });
    vi.mocked(logoutServer).mockResolvedValue(undefined);
    vi.mocked(markAnnouncementRead).mockResolvedValue(undefined);
    vi.mocked(registerEndpointDevice).mockResolvedValue(undefined);
    vi.mocked(changePassword).mockResolvedValue(undefined);
    localStorage.clear();
    useAppStore.setState({
      host: null,
      connection: null,
      session: null,
      bootstrap: null,
      themeMode: "system",
      locale: "zh_CN",
      portalCardSize: "standard",
      networkConnection: { selectedWifiKey: "", wifiAutoConnect: false, wiredAutoConnect: false },
    });
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("restores a session into the App-owned home with one desktop portal entry", async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    await act(async () => {
      root.render(
        <ConfigProvider>
          <AntApp>
            <QueryClientProvider client={queryClient}>
              <DesktopApp />
            </QueryClientProvider>
          </AntApp>
        </ConfigProvider>,
      );
    });
    await act(async () => {
      await vi.waitFor(() => expect(container.textContent).toContain("首页"));
    });

    expect(container.textContent).toContain("admin");
    expect(container.textContent).toContain("个人资料");
    expect(container.textContent).toContain("设置");
    expect(container.textContent).toContain("当前账号没有查看公告的权限");
    expect(
      container.querySelector(".status-band")?.getAttribute("aria-label"),
    ).toBe("会话状态");
    expect(container.textContent).toContain("软件库");
    expect(container.textContent).toContain("应用门户");
    expect(getAnnouncementInbox).not.toHaveBeenCalled();
    expect(registerEndpointDevice).toHaveBeenCalledWith("endpoint-mac-1", {
      name: "macbook.local",
      hostname: "macbook.local",
      platform: "darwin",
      deviceType: "laptop",
      reportedFacts: expect.objectContaining({ architecture: "arm64" }),
    });
  });

  it("logs in with a password and commits bootstrap before showing home", async () => {
    vi.mocked(restoreSession).mockResolvedValueOnce(null);
    const queryClient = await renderApp();
    await act(async () => {
      await vi.waitFor(() => expect(getLoginOptions).toHaveBeenCalledOnce());
      await vi.waitFor(() => expect(getAuthProviders).toHaveBeenCalledOnce());
      await vi.waitFor(() =>
        expect(
          queryClient.getQueryState([
            "auth",
            "login-options",
            useAppStore.getState().host?.serverUrl,
          ])?.status,
        ).toBe("success"),
      );
      await vi.waitFor(() =>
        expect(
          queryClient.getQueryState([
            "auth",
            "providers",
            useAppStore.getState().host?.serverUrl,
          ])?.status,
        ).toBe("success"),
      );
    });
    await waitForUI(() =>
      expect(
        container.querySelector('input[autocomplete="username"]'),
      ).not.toBeNull(),
    );

    await setInput(
      container.querySelector('input[autocomplete="username"]'),
      "admin",
    );
    await setInput(
      container.querySelector('input[autocomplete="current-password"]'),
      "secret-password",
    );
    const signIn = findButton(container, "登录");
    expect(signIn).not.toBeNull();
    await act(async () => signIn?.click());
    await act(async () => {
      await vi.waitFor(() => expect(container.textContent).toContain("首页"));
    });

    expect(loginWithPassword).toHaveBeenCalledWith("admin", "secret-password");
    expect(getBootstrap).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().session?.accessToken).toBe("password-token");
    expect(useAppStore.getState().bootstrap?.currentUser.userId).toBe("user-1");
  });

  it("treats an unreachable default Server as unconfigured", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      serverUrl: "http://127.0.0.1:8080",
      configurationSource: "default",
    });
    vi.mocked(checkServer).mockResolvedValueOnce({
      status: "offline",
      serverUrl: "http://127.0.0.1:8080",
      code: "server_unreachable",
    });

    await renderApp();
    await waitForUI(() =>
      expect(container.textContent).toContain("尚未连接组织服务"),
    );

    expect(useAppStore.getState().connection).toMatchObject({
      status: "unconfigured",
      code: "server_not_configured",
    });
    expect(
      container.querySelector('input[autocomplete="username"]'),
    ).not.toBeNull();
    expect(container.textContent).toContain("连接设置");
  });

  it("keeps login and connection settings available when the saved Server is offline", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      serverUrl: "https://offline.example.com",
      configurationSource: "saved",
    });
    vi.mocked(checkServer).mockResolvedValueOnce({
      status: "offline",
      serverUrl: "https://offline.example.com",
      code: "server_unreachable",
    });
    vi.mocked(getLoginOptions).mockRejectedValueOnce(new Error("offline"));
    vi.mocked(getAuthProviders).mockRejectedValueOnce(new Error("offline"));

    await renderApp();
    await waitForUI(() =>
      expect(container.textContent).toContain("无法连接服务"),
    );

    expect(
      container.querySelector('input[autocomplete="username"]'),
    ).not.toBeNull();
    expect(container.textContent).toContain("连接设置");
    expect(container.textContent).toContain("https://offline.example.com");
  });

  it("saves an enterprise address while the target Server is offline", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      serverUrl: "https://offline.example.com",
      configurationSource: "saved",
    });
    vi.mocked(checkServer)
      .mockResolvedValueOnce({
        status: "offline",
        serverUrl: "https://offline.example.com",
        code: "server_unreachable",
      })
      .mockResolvedValueOnce({
        status: "offline",
        serverUrl: "https://enterprise.example.com",
        code: "server_unreachable",
      });
    vi.mocked(getLoginOptions).mockRejectedValueOnce(new Error("offline"));
    vi.mocked(getAuthProviders).mockRejectedValueOnce(new Error("offline"));
    vi.mocked(configureServer).mockResolvedValueOnce({
      ...hostState,
      serverUrl: "https://enterprise.example.com",
      configurationSource: "saved",
    });

    await renderApp();
    await waitForUI(() =>
      expect(container.textContent).toContain("连接设置"),
    );
    const settingsButton = findButton(container, "连接设置");
    await act(async () => settingsButton?.click());
    await waitForUI(() =>
      expect(
        container.querySelector('input[autocomplete="url"]'),
      ).not.toBeNull(),
    );
    const input = container.querySelector<HTMLInputElement>(
      'input[autocomplete="url"]',
    );
    await setInput(input, "https://enterprise.example.com");
    const save =
      findButton(container, "重试") || findButton(container, "检查并连接");
    await act(async () => save?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(configureServer).toHaveBeenCalledWith(
          "https://enterprise.example.com",
        ),
      );
    });
    expect(useAppStore.getState().host?.serverUrl).toBe(
      "https://enterprise.example.com",
    );
  });

  it("shows hosted allocation status and retries without probing the default loopback", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      serverUrl: "http://127.0.0.1:8080",
      configurationSource: "hosted",
      hostedAllocation: {
        status: "failed",
        code: "machine_allocation_unavailable",
        retryable: true,
      },
    });
    vi.mocked(getLoginOptions).mockRejectedValueOnce(new Error("offline"));
    vi.mocked(getAuthProviders).mockRejectedValueOnce(new Error("offline"));
    vi.mocked(retryHostedAllocation).mockResolvedValueOnce({
      ...hostState,
      serverUrl: "https://k7m2x9b4.app.opensoha.com",
      configurationSource: "hosted",
      hostedAllocation: { status: "resolved", alias: "k7m2x9b4" },
    });

    await renderApp();
    await waitForUI(() =>
      expect(container.textContent).toContain("本机设备地址尚未分配"),
    );
    expect(useAppStore.getState().connection).toMatchObject({
      status: "unconfigured",
      code: "hosted_alias_unassigned",
    });
    expect(checkServer).not.toHaveBeenCalledWith("http://127.0.0.1:8080");
    const retry = findButton(container, "重试分配");
    expect(retry).not.toBeNull();
    await act(async () => retry?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(useAppStore.getState().host?.serverUrl).toBe(
          "https://k7m2x9b4.app.opensoha.com",
        ),
      );
    });
  });

  it("offers macOS network authorization before hosted login and only enables on click", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      configurationSource: "hosted",
      serverUrl: "http://127.0.0.1:8080",
      hostedAllocation: { status: "unassigned", retryable: true },
    });
    vi.mocked(macNetworkService).mockResolvedValueOnce({ state: "not_registered" })
      .mockResolvedValueOnce({ state: "requires_approval" });
    await renderApp();
    await waitForUI(() => expect(findButton(container, "启用网络服务")).not.toBeNull());
    expect(macNetworkService).not.toHaveBeenCalledWith("enable");
    await act(async () => findButton(container, "启用网络服务")?.click());
    await waitForUI(() => expect(container.textContent).toContain("请在 macOS 系统设置的登录项中批准"));
    expect(macNetworkService).toHaveBeenCalledWith("enable");
  });

  it("keeps an online Server distinct when bootstrap fails and retries startup", async () => {
    vi.mocked(getBootstrap)
      .mockRejectedValueOnce(
        new ApiError(503, "upstream_unavailable", "Try again later"),
      )
      .mockResolvedValueOnce(bootstrap);

    await renderApp();
    await waitForUI(() =>
      expect(container.textContent).toContain("无法加载桌面会话"),
    );

    expect(useAppStore.getState().connection?.status).toBe("online");
    expect(container.textContent).not.toContain("尚未连接组织服务");

    await act(async () => findButton(container, "重试")?.click());
    await waitForUI(() => expect(container.textContent).toContain("首页"));

    expect(restoreSession).toHaveBeenCalledTimes(2);
    expect(getBootstrap).toHaveBeenCalledTimes(2);
  });

  it("redirects direct authenticated routes to login without a session", async () => {
    const queryClient = await renderApp(["/settings"]);
    await waitForLoginQueries(queryClient);
    await waitForUI(() => expect(container.textContent).toContain("登录 Soha"));

    expect(container.textContent).not.toContain("管理这个桌面客户端的外观");
  });

  it("protects direct portal routes with the existing App session guard", async () => {
    const queryClient = await renderApp(["/portal"]);
    await waitForLoginQueries(queryClient);
    await waitForUI(() => expect(container.textContent).toContain("登录 Soha"));

    expect(getPortalBootstrap).not.toHaveBeenCalled();
  });

  it("returns to login with a session-expired message when refresh invalidates the session", async () => {
    const queryClient = await renderAppToHome();
    const listener = vi
      .mocked(setSessionListener)
      .mock.calls.find(([candidate]) => typeof candidate === "function")?.[0];
    expect(listener).toBeTypeOf("function");

    await act(async () => listener?.(null));
    await waitForLoginQueries(queryClient);
    await waitForUI(() =>
      expect(document.body.textContent).toContain("会话已过期，请重新登录"),
    );

    expect(useAppStore.getState().session).toBeNull();
    expect(container.textContent).toContain("登录 Soha");
  });

  it.each([{ permissionKeys: [] }, { permissionKeys: ["observe.ai.chat"] }])("replaces the authority snapshot when a session is renewed (%j)", async ({ permissionKeys }) => {
    vi.mocked(getBootstrap).mockResolvedValueOnce({ ...bootstrap, permissionSnapshot: { permissionKeys: ["observe.ai.chat"] } });
    const queryClient = await renderAppToHome();
    expect(container.textContent).toContain("Heya");
    queryClient.setQueryData(["refresh-fixture"], "same-owner-data");
    const listener = vi.mocked(setSessionListener).mock.calls.find(([candidate]) => typeof candidate === "function")?.[0];
    const fresh = { ...bootstrap, permissionSnapshot: { permissionKeys } };
    await act(async () => listener?.({ accessToken: "renewed-fixture", user: principal }, fresh));
    expect(useAppStore.getState().bootstrap).toEqual(fresh);
    expect(queryClient.getQueryData(["refresh-fixture"])).toBe("same-owner-data");
    expect(container.textContent?.includes("Heya")).toBe(permissionKeys.includes("observe.ai.chat"));
  });

  it("drops the previous user's query cache when refresh changes identity", async () => {
    const queryClient = await renderAppToHome();
    queryClient.setQueryData(["refresh-fixture"], "previous-user-data");
    const listener = vi.mocked(setSessionListener).mock.calls.find(([candidate]) => typeof candidate === "function")?.[0];
    const nextUser = { ...principal, userId: "next-user" };
    await act(async () => listener?.({ accessToken: "renewed-fixture", user: nextUser }, { ...bootstrap, user: nextUser, currentUser: nextUser }));
    expect(useAppStore.getState().session?.user.userId).toBe("next-user");
    expect(queryClient.getQueryData(["refresh-fixture"])).toBeUndefined();
  });

  it("shows a credential error without committing a failed password login", async () => {
    vi.mocked(restoreSession).mockResolvedValueOnce(null);
    vi.mocked(loginWithPassword).mockRejectedValueOnce(
      new ApiError(401, "invalid_credentials", "Unauthorized"),
    );
    const queryClient = await renderApp();
    await waitForLoginQueries(queryClient);
    await waitForUI(() =>
      expect(
        container.querySelector('input[autocomplete="username"]'),
      ).not.toBeNull(),
    );

    await setInput(
      container.querySelector('input[autocomplete="username"]'),
      "admin",
    );
    await setInput(
      container.querySelector('input[autocomplete="current-password"]'),
      "wrong-password",
    );
    await act(async () => findButton(container, "登录")?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(document.body.textContent).toContain(
          "登录失败，请检查账号和密码",
        ),
      );
    });

    expect(loginWithPassword).toHaveBeenCalledWith("admin", "wrong-password");
    expect(getBootstrap).not.toHaveBeenCalled();
    expect(useAppStore.getState().session).toBeNull();
  });

  it("ignores the Server slider option and submits the password form directly", async () => {
    vi.mocked(restoreSession).mockResolvedValueOnce(null);
    vi.mocked(getLoginOptions).mockResolvedValueOnce({
      localPasswordLoginEnabled: true,
      verification: { sliderEnabled: true },
    });
    vi.mocked(loginWithPassword).mockRejectedValueOnce(
      new ApiError(401, "invalid_credentials", "Unauthorized"),
    );
    const queryClient = await renderApp();
    await waitForLoginQueries(queryClient);
    await waitForUI(() =>
      expect(
        container.querySelector('input[autocomplete="username"]'),
      ).not.toBeNull(),
    );

    const signIn = findButton(container, "登录");
    expect(container.querySelector('[role="slider"]')).toBeNull();
    expect(container.textContent).not.toContain("登录验证");
    expect(signIn?.disabled).toBe(false);
    expect(
      container.querySelector('input[autocomplete="current-password"]'),
    ).not.toBeNull();

    await setInput(
      container.querySelector('input[autocomplete="username"]'),
      "admin",
    );
    await setInput(
      container.querySelector('input[autocomplete="current-password"]'),
      "wrong-password",
    );
    await act(async () => signIn?.click());
    await waitForUI(() =>
      expect(document.body.textContent).toContain("登录失败，请检查账号和密码"),
    );

    expect(loginWithPassword).toHaveBeenCalledWith("admin", "wrong-password");
    expect(getBootstrap).not.toHaveBeenCalled();
    expect(useAppStore.getState().session).toBeNull();
  });

  it("keeps theme controls in Settings and marks macOS layouts for the titlebar safe area", async () => {
    vi.mocked(restoreSession).mockResolvedValueOnce(null);
    const queryClient = await renderApp();
    await waitForLoginQueries(queryClient);
    await waitForUI(() =>
      expect(container.querySelector(".login-screen")).not.toBeNull(),
    );

    expect(
      container.querySelector(".login-screen")?.getAttribute("data-platform"),
    ).toBe("darwin");
    expect(container.querySelector('button[aria-label="深色"]')).toBeNull();
    expect(container.querySelector('button[aria-label="浅色"]')).toBeNull();
  });

  it("does not start provider login while password login is pending", async () => {
    vi.mocked(restoreSession).mockResolvedValueOnce(null);
    vi.mocked(getAuthProviders).mockResolvedValueOnce([
      { id: "oidc-main", type: "oidc", name: "Corporate OIDC", enabled: true },
    ]);
    let resolvePassword!: (session: {
      accessToken: string;
      user: typeof principal;
    }) => void;
    vi.mocked(loginWithPassword).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolvePassword = resolve;
        }),
    );
    const queryClient = await renderApp();
    await waitForLoginQueries(queryClient);
    await waitForUI(() =>
      expect(findButton(container, "Corporate OIDC")).not.toBeNull(),
    );

    await setInput(
      container.querySelector('input[autocomplete="username"]'),
      "admin",
    );
    await setInput(
      container.querySelector('input[autocomplete="current-password"]'),
      "secret-password",
    );
    const signIn = findButton(container, "登录");
    const provider = findButton(container, "Corporate OIDC");
    await act(async () => {
      signIn?.click();
      provider?.click();
    });

    expect(loginWithPassword).toHaveBeenCalledOnce();
    expect(loginWithProvider).not.toHaveBeenCalled();
    expect(provider?.disabled).toBe(true);

    await act(async () =>
      resolvePassword({ accessToken: "password-token", user: principal }),
    );
    await waitForUI(() => expect(container.textContent).toContain("首页"));
  });

  it("hides password fields when local login is disabled and keeps enabled providers", async () => {
    vi.mocked(restoreSession).mockResolvedValueOnce(null);
    vi.mocked(getLoginOptions).mockResolvedValueOnce({
      localPasswordLoginEnabled: false,
      verification: { sliderEnabled: false },
    });
    vi.mocked(getAuthProviders).mockResolvedValueOnce([
      { id: "oidc-main", type: "oidc", name: "Corporate OIDC", enabled: true },
      {
        id: "disabled",
        type: "oidc",
        name: "Disabled Provider",
        enabled: false,
      },
    ]);
    const queryClient = await renderApp();
    await waitForLoginQueries(queryClient);
    await waitForUI(() =>
      expect(container.textContent).toContain("此组织未启用本地密码登录"),
    );

    expect(
      container.querySelector('input[autocomplete="current-password"]'),
    ).toBeNull();
    expect(container.textContent).toContain("Corporate OIDC");
    expect(container.textContent).not.toContain("Disabled Provider");
  });

  it("cancels a pending provider login without creating a session", async () => {
    vi.mocked(restoreSession).mockResolvedValueOnce(null);
    vi.mocked(getAuthProviders).mockResolvedValueOnce([
      { id: "oidc-main", type: "oidc", name: "Corporate OIDC", enabled: true },
    ]);
    let providerSignal: AbortSignal | undefined;
    vi.mocked(loginWithProvider).mockImplementationOnce(
      (_providerId, signal) =>
        new Promise((_resolve, reject) => {
          providerSignal = signal;
          signal.addEventListener(
            "abort",
            () => reject(new DOMException("Aborted", "AbortError")),
            { once: true },
          );
        }),
    );
    const queryClient = await renderApp();
    await waitForLoginQueries(queryClient);

    await waitForUI(() =>
      expect(findButton(container, "Corporate OIDC")).not.toBeNull(),
    );
    const providerButton = findButton(container, "Corporate OIDC");
    expect(providerButton).not.toBeNull();
    await act(async () =>
      providerButton?.dispatchEvent(
        new MouseEvent("click", { bubbles: true, cancelable: true }),
      ),
    );
    expect(loginWithProvider).toHaveBeenCalledOnce();
    await waitForUI(() =>
      expect(container.textContent).toContain("正在完成组织登录"),
    );
    expect(providerSignal?.aborted).toBe(false);

    await act(async () => findButton(container, "取消")?.click());
    await act(async () => {
      await vi.waitFor(() => expect(providerSignal?.aborted).toBe(true));
      await vi.waitFor(() =>
        expect(findButton(container, "Corporate OIDC")).not.toBeNull(),
      );
    });
    expect(getBootstrap).not.toHaveBeenCalled();
    expect(useAppStore.getState().session).toBeNull();
  });

  it("uses native sidebar chrome and clears local session when icon logout fails remotely", async () => {
    vi.mocked(logoutServer).mockRejectedValueOnce(new Error("offline"));
    const queryClient = await renderAppToHome();
    queryClient.setQueryData(["private"], { secret: true });

    const footer = container.querySelector(".sidebar-footer");
    const logout =
      footer?.querySelector<HTMLButtonElement>(
        'button[aria-label="退出登录"]',
      ) ?? null;
    expect(container.querySelector(".brand")).toBeNull();
    expect(container.querySelector(".sidebar-drag-region")).not.toBeNull();
    expect(logout).not.toBeNull();
    expect(logout?.textContent).toBe("");
    expect(logout?.getAttribute("title")).toBe("退出登录");
    await act(async () => logout?.click());
    await act(async () => {
      await vi.waitFor(() => expect(getLoginOptions).toHaveBeenCalledOnce());
      await vi.waitFor(() => expect(getAuthProviders).toHaveBeenCalledOnce());
      await vi.waitFor(() =>
        expect(
          queryClient.getQueryState([
            "auth",
            "login-options",
            useAppStore.getState().host?.serverUrl,
          ])?.status,
        ).toBe("success"),
      );
      await vi.waitFor(() =>
        expect(
          queryClient.getQueryState([
            "auth",
            "providers",
            useAppStore.getState().host?.serverUrl,
          ])?.status,
        ).toBe("success"),
      );
    });

    expect(logoutServer).toHaveBeenCalledOnce();
    expect(clearHostSession).toHaveBeenCalledOnce();
    expect(useAppStore.getState().session).toBeNull();
    expect(useAppStore.getState().bootstrap).toBeNull();
    expect(queryClient.getQueryData(["private"])).toBeUndefined();
  });

  it("keeps the sidebar navigation at its full size", async () => {
    await renderAppToHome();

    const shell = container.querySelector(".desktop-shell");
    expect(shell?.hasAttribute("data-navigation-size")).toBe(false);
    expect(container.querySelector('button[aria-label="收起导航"]')).toBeNull();
    expect(
      container.querySelector(".nav-item > span:last-child")?.textContent,
    ).toBe("首页");
  });

  it("switches Wi-Fi, wired, VPN, and proxy under one network entry", async () => {
    await renderAppToHome();
    await clickNavigation("网络");

    const labels = Array.from(
      container.querySelectorAll(".nav-item > span:last-child"),
    ).map((item) => item.textContent?.trim());
    expect(labels).toContain("网络");
    expect(labels).not.toContain("VPN");
    expect(labels).not.toContain("代理");

    await waitForUI(() =>
      expect(container.textContent).toContain("当前网络服务尚不支持原生 EAP 接入配置"),
    );
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(true);
    const linkDetails = container.querySelector('[aria-label="当前系统网络信息"]');
    expect(linkDetails?.closest("details")).toBeNull();
    expect(Array.from(linkDetails?.querySelectorAll("dd") ?? [], (value) => value.textContent))
      .toEqual(["192.0.2.10", "192.0.2.1", "192.0.2.53"]);
    expect(container.textContent).not.toContain("诊断详情");

    await clickSegmentedOption("有线网络");
    expect(Array.from(container.querySelectorAll('[aria-label="当前系统网络信息"] dd'), (value) => value.textContent))
      .toEqual(["—", "—", "—"]);
    expect(findButton(container, "连接 Wi-Fi")).toBeNull();
    expect(container.textContent).toContain("请将网线接入组织的有线网络");
    await act(async () => useAppStore.getState().setNetworkConnection({ selectedWifiKey: JSON.stringify(["site-1", "Soha-Staff"]), wifiAutoConnect: true, wiredAutoConnect: true }));
    expect(runAdmissionAction).not.toHaveBeenCalled();

    await clickSegmentedOption("VPN");
    await waitForUI(() =>
      expect(container.textContent).toContain("等待组织连接配置"),
    );
    expect(container.querySelector(".vpn-mode-switch")).toBeNull();
    expect(container.textContent).toContain("连接方案由组织统一管理");
    expect(container.querySelector<HTMLButtonElement>(".vpn-panel .network-connect-button")?.disabled).toBe(true);

    await clickSegmentedOption("上网代理");
    expect(container.textContent).toContain("macOS 代理执行服务尚未随当前构建交付");
    expect(container.querySelector(".nav-item.active")?.textContent).toContain("网络");
  });

  it.each([false, true])("gates an approved automatic Wi-Fi attempt (profile changes during probe: %s)", async (changesDuringProbe) => {
    const approved = { id: "authorized-ssid", siteId: "site-1", accessMedium: "wifi" as const, ssid: "Staff-A", adapterId: "wifi-1", state: "installed" as const };
    const denied = { ...approved, id: "denied-ssid", ssid: "Staff-B" };
    const status = { supported: true, profiles: [approved, denied], adapters: [{ id: "wifi-1", name: "en0", medium: "wifi" as const, macAddress: "02:00:00:00:00:01", enabled: true, linkUp: true }] };
    vi.mocked(getAdmissionStatus).mockResolvedValue(status);
    vi.mocked(getNetworkAdmissionChoices).mockResolvedValue({
      items: [{ accessNetworkId: approved.id, siteId: "site-1", siteName: "上海总部", accessMedium: "wifi", ssid: approved.ssid,
        authentication: "radius_802_1x", // gitleaks:allow -- public protocol enum
        accessProfile: "full", policyVersion: 7, autoConnect: true, recommendationPriority: 1 }],
      bootstrapNetworks: [],
    });
    const client = await renderAppToHome();
    await clickNavigation("网络");
    await chooseAdmissionProfile("Staff-A");
    expect(document.body.textContent).not.toContain("Staff-B");
    const autoConnect = container.querySelector<HTMLInputElement>('label.ant-checkbox-wrapper input');
    await act(async () => autoConnect?.click());
    expect(runAdmissionAction).not.toHaveBeenCalled();
    vi.mocked(runAdmissionAction).mockResolvedValue(status);
    const disconnected = { known: true, connected: false, dnsServers: [] };
    if (changesDuringProbe) {
      let releaseProbe!: (result: typeof disconnected) => void;
      vi.mocked(getNetworkLinkStatus).mockImplementationOnce(() => new Promise((resolve) => { releaseProbe = resolve; }));
      await act(async () => client.setQueryData(["native-network-link"], disconnected));
      await waitForUI(() => expect(releaseProbe).toBeTypeOf("function"));
      await act(async () => client.setQueriesData({ queryKey: ["network-admission"] }, {
        ...status,
        profiles: [{ ...approved, eapMethod: "ttls", innerMethod: "pap", credentialInteraction: "system-prompt" }],
      }));
      await act(async () => releaseProbe(disconnected));
      expect(runAdmissionAction).not.toHaveBeenCalled();
      return;
    }
    vi.mocked(getNetworkLinkStatus).mockResolvedValue(disconnected);
    await act(async () => client.setQueryData(["native-network-link"], disconnected));
    await waitForUI(() => expect(runAdmissionAction).toHaveBeenCalledWith("connect", { profileId: approved.id }));
    expect(runAdmissionAction).toHaveBeenCalledTimes(1);
  });

  it("requires system installation and activation before offering EAP Wi-Fi connection", async () => {
    useAuthorizedWiFi("Soha-Staff");
    const pending = { supported: true, profiles: [{ id: "eap-1", siteId: "site-1", accessMedium: "wifi" as const, ssid: "Soha-Staff", adapterId: "wifi-1", state: "installation_required" as const, artifactPath: "/Users/example/Soha-EAP-test.mobileconfig" }], adapters: [{ id: "wifi-1", name: "en0", medium: "wifi" as const, macAddress: "02:00:00:00:00:01", enabled: true, linkUp: true }] };
    vi.mocked(getAdmissionStatus).mockResolvedValue(pending);
    await renderAppToHome();
    await clickNavigation("网络");
    await chooseAdmissionProfile("Soha-Staff");
    await waitForUI(() => expect(container.textContent).toContain("等待系统安装"));
    expect(container.textContent).toContain("其信任范围由操作系统及安装方式决定");
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(true);
    await act(async () => container.querySelector<HTMLElement>(".admission-settings > summary")?.click());
    vi.mocked(runAdmissionAction).mockResolvedValueOnce(pending);
    await act(async () => findButton(container, "在系统中安装")?.click());
    await waitForUI(() => expect(runAdmissionAction).toHaveBeenCalledWith("open", { profileId: "eap-1" }));
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(true);
    const ready = { ...pending, profiles: [{ ...pending.profiles[0], state: "installed" as const }] };
    vi.mocked(runAdmissionAction).mockResolvedValueOnce(ready);
    vi.mocked(getAdmissionStatus).mockResolvedValue(ready);
    await act(async () => findButton(container, "检查安装与激活")?.click());
    await waitForUI(() => expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(false));
    vi.mocked(runAdmissionAction).mockResolvedValueOnce(ready);
    await act(async () => findButton(container, "连接 Wi-Fi")?.click());
    await waitForUI(() => expect(runAdmissionAction).toHaveBeenCalledWith("connect", { profileId: "eap-1" }));
    expect(localStorage.getItem("soha-app-preferences") ?? "").not.toContain("mobileconfig");
  });

  it("shows the last Core NAS observation independently of an unknown local link", async () => {
    const approved = { id: "tls-ssid", siteId: "site-1", accessMedium: "wifi" as const, ssid: "Staff-TLS", adapterId: "wifi-1", state: "installed" as const, eapMethod: "tls" as const };
    const admission = { supported: true, profiles: [approved], adapters: [{ id: "wifi-1", name: "en0", medium: "wifi" as const, macAddress: "02:00:00:00:00:01", enabled: true, linkUp: true }] };
    vi.mocked(getAdmissionStatus).mockResolvedValue(admission);
    const observedAt = "2026-11-22T08:30:00Z";
    const option = { accessNetworkId: approved.id, siteId: "site-1", siteName: "上海总部", accessMedium: "wifi" as const, ssid: approved.ssid,
      authentication: "radius_802_1x" as const, // gitleaks:allow -- public protocol enum
      accessProfile: "full" as const, policyVersion: 7,
      nasSession: { state: "observed" as const, lastReceivedAt: observedAt } };
    vi.mocked(getNetworkAdmissionChoices).mockResolvedValue({ items: [option], bootstrapNetworks: [] });
    vi.mocked(getNetworkLinkStatus).mockResolvedValue({ known: false, connected: false, dnsServers: [] });
    const client = await renderAppToHome();
    await clickNavigation("网络");
    await chooseAdmissionProfile("Staff-TLS");
    await waitForUI(() => expect(container.textContent).toContain("已观测到 NAS 会话"));
    expect(container.textContent).toContain("本机链路");
    const observation = container.querySelector('[aria-label="最近 Core/NAS 会话观测"]');
    expect(observation?.textContent).toContain("已观测到 NAS 会话");
    expect(observation?.querySelector("time")?.getAttribute("datetime")).toBe(observedAt);

    const admissionKey = client.getQueryCache().findAll({ queryKey: ["network-admission"] })[0]?.queryKey;
    expect(admissionKey).toBeDefined();
    await act(async () => client.setQueryData(admissionKey!, { ...admission, profiles: [{ ...approved, eapMethod: "ttls" }] }));
    await waitForUI(() => expect(observation?.textContent).toContain("TTLS 会话无法核对到本机"));
    expect(observation?.querySelector("time")).toBeNull();
    await act(async () => client.setQueryData(admissionKey!, admission));

    const optionsKey = client.getQueryCache().findAll({ queryKey: ["network-connection-options"] })[0]?.queryKey;
    expect(optionsKey).toBeDefined();
    vi.mocked(getNetworkAdmissionChoices).mockResolvedValue({ items: [{ ...option, nasSession: { state: "ended" as const } }], bootstrapNetworks: [] });
    await act(async () => client.setQueryData(optionsKey!, { items: [{ ...option, nasSession: { state: "ended" as const } }], bootstrapNetworks: [] }));
    await waitForUI(() => expect(observation?.textContent).toContain("会话已结束或授权已失效"));
    expect(observation?.querySelector("time")).toBeNull();
    vi.mocked(getNetworkAdmissionChoices).mockResolvedValue({ items: [{ ...option, nasSession: undefined }], bootstrapNetworks: [] });
    await act(async () => client.setQueryData(optionsKey!, { items: [{ ...option, nasSession: undefined }], bootstrapNetworks: [] }));
    await waitForUI(() => expect(observation?.textContent).toContain("不可用"));
  });

  it("uses a transient TTLS admission password without caching it and clears it after failure", async () => {
    useAuthorizedWiFi("Staff-password");
    const profile = { id: "ttls-1", siteId: "site-1", accessMedium: "wifi" as const, ssid: "Staff-password", adapterId: "wifi-1", state: "installed" as const, eapMethod: "ttls" as const, innerMethod: "pap" as const, credentialInteraction: "app-input" as const, supported: true };
    const status = { supported: true, profiles: [profile], adapters: [{ id: "wifi-1", name: "en0", medium: "wifi" as const, macAddress: "02:00:00:00:00:01", enabled: true, linkUp: true }] };
    vi.mocked(getAdmissionStatus).mockResolvedValue(status);
    const client = await renderAppToHome();
    await clickNavigation("网络");
    await chooseAdmissionProfile("Staff-password");
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(true);
    const input = container.querySelector<HTMLInputElement>('input[aria-label="本次网络接入密码"]');
    await setInput(input, "  test password  ");
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(false);
    vi.mocked(runAdmissionAction).mockRejectedValueOnce(new Error("connection rejected"));
    await act(async () => findButton(container, "连接 Wi-Fi")?.click());
    await waitForUI(() => expect(runAdmissionAction).toHaveBeenCalledWith("connect", { profileId: "ttls-1", password: "  test password  " }));
    await waitForUI(() => expect(input?.value).toBe(""));
    expect(JSON.stringify(client.getMutationCache().getAll().map((mutation) => mutation.state.variables))).not.toContain("test password");
    expect(JSON.stringify(client.getQueryCache().getAll().map((query) => query.state.data))).not.toContain("test password");
    expect(localStorage.getItem("soha-app-preferences") ?? "").not.toContain("test password");
    await setInput(input, "密".repeat(25));
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(true);
    expect(container.textContent).toContain("1至72字节");
  });

  it("uses the system TTLS password prompt without collecting a password", async () => {
    useAuthorizedWiFi("Staff-prompt");
    const status = { supported: true, profiles: [{ id: "ttls-prompt", siteId: "site-1", accessMedium: "wifi" as const, ssid: "Staff-prompt", adapterId: "wifi-1", state: "action_required" as const, eapMethod: "ttls" as const, innerMethod: "pap" as const, credentialInteraction: "system-prompt" as const, supported: true }], adapters: [{ id: "wifi-1", name: "en0", medium: "wifi" as const, macAddress: "02:00:00:00:00:01", enabled: true, linkUp: true }] };
    vi.mocked(getAdmissionStatus).mockResolvedValue(status);
    vi.mocked(runAdmissionAction).mockResolvedValueOnce(status);
    await renderAppToHome();
    await clickNavigation("网络");
    await chooseAdmissionProfile("Staff-prompt");
    expect(container.querySelector('input[type="password"]')).toBeNull();
    expect(container.textContent).toContain("等待系统认证");
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(false);
    await act(async () => findButton(container, "连接 Wi-Fi")?.click());
    await waitForUI(() => expect(runAdmissionAction).toHaveBeenCalledWith("connect", { profileId: "ttls-prompt" }));
    expect(container.textContent).toContain("请在系统界面完成密码认证");
  });

  it("does not offer unsupported TTLS admission while retaining precise removal", async () => {
    useAuthorizedWiFi("Staff-password");
    const status = { supported: true, profiles: [{ id: "ttls-1", siteId: "site-1", accessMedium: "wifi" as const, ssid: "Staff-password", adapterId: "wifi-1", state: "installed" as const, eapMethod: "ttls" as const, innerMethod: "pap" as const, supported: false, unsupportedReason: "method_unsupported" }], adapters: [{ id: "wifi-1", name: "en0", medium: "wifi" as const, macAddress: "02:00:00:00:00:01", enabled: true, linkUp: true }] };
    vi.mocked(getAdmissionStatus).mockResolvedValue(status);
    await renderAppToHome();
    await clickNavigation("网络");
    await chooseAdmissionProfile("Staff-password");
    expect(findButton(container, "准备接入配置")?.disabled).toBe(true);
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(true);
    expect(container.querySelector('input[type="password"]')).toBeNull();
    expect(container.textContent).toContain("不支持组织指定的认证方式");
    expect(findButton(container, "移除本机配置")?.disabled).toBe(false);
    expect(runAdmissionAction).not.toHaveBeenCalled();
  });

  it("requires a new explicit choice when the selected admission profile disappears", async () => {
    useAuthorizedWiFi("Staff-A", "Staff-B");
    const first = { id: "eap-1", siteId: "site-1", accessMedium: "wifi" as const, ssid: "Staff-A", adapterId: "wifi-1", state: "installed" as const };
    const second = { ...first, id: "eap-2", ssid: "Staff-B" };
    const status = { supported: true, profiles: [first, second], adapters: [{ id: "wifi-1", name: "en0", medium: "wifi" as const, macAddress: "02:00:00:00:00:01", enabled: true, linkUp: true }] };
    vi.mocked(getAdmissionStatus).mockResolvedValue(status);
    const client = await renderAppToHome();
    await clickNavigation("网络");
    await chooseAdmissionProfile("Staff-A");
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(false);
    const refreshed = { ...status, profiles: [second] };
    vi.mocked(getAdmissionStatus).mockResolvedValue(refreshed);
    await act(async () => client.setQueriesData({ queryKey: ["network-admission"] }, refreshed));
    await waitForUI(() => expect(container.textContent).toContain("请重新选择"));
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(true);
    expect(findButton(container, "准备接入配置")?.disabled).toBe(true);
    expect(findButton(container, "移除本机配置")).toBeNull();
    expect(runAdmissionAction).not.toHaveBeenCalled();
    await act(async () => client.setQueriesData({ queryKey: ["network-admission"] }, status));
    expect(findButton(container, "连接 Wi-Fi")?.disabled).toBe(true);
    expect(container.textContent).toContain("请重新选择");
    await chooseAdmissionProfile("Staff-B");
    vi.mocked(runAdmissionAction).mockResolvedValueOnce(refreshed);
    await act(async () => findButton(container, "连接 Wi-Fi")?.click());
    await waitForUI(() => expect(runAdmissionAction).toHaveBeenCalledWith("connect", { profileId: "eap-2" }));
  });

  it("shows a foreground connection failure and recovers on retry", async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    await act(async () => {
      root.render(
        <ConfigProvider>
          <AntApp>
            <QueryClientProvider client={queryClient}>
              <DesktopApp />
            </QueryClientProvider>
          </AntApp>
        </ConfigProvider>,
      );
    });
    await act(async () => {
      await vi.waitFor(() =>
        expect(
          container.querySelector(".connection-indicator.online"),
        ).not.toBeNull(),
      );
    });

    vi.mocked(checkServer).mockResolvedValueOnce({
      status: "offline",
      serverUrl: "https://soha.example.com",
      code: "server_unreachable",
    });
    await act(async () => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await act(async () => {
      await vi.waitFor(() =>
        expect(
          container.querySelector(".connection-indicator.offline"),
        ).not.toBeNull(),
      );
    });
    expect(
      container.querySelector(".connection-indicator")?.textContent,
    ).toContain("无法连接服务");
    expect(
      container.querySelector(".status-band .connection-state.offline"),
    ).not.toBeNull();

    const retry = container.querySelector<HTMLButtonElement>(
      'button[aria-label="重试"]',
    );
    expect(retry).not.toBeNull();
    await act(async () => retry?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(
          container.querySelector(".connection-indicator.online"),
        ).not.toBeNull(),
      );
    });
    expect(
      container.querySelector(".connection-indicator")?.textContent,
    ).toContain("已连接");
  });

  it("requests announcements only with permission and marks an unread item", async () => {
    vi.mocked(getBootstrap).mockResolvedValueOnce({
      ...bootstrap,
      permissionSnapshot: { permissionKeys: ["system.announcements.view"] },
    });
    vi.mocked(getAnnouncementInbox).mockResolvedValue({
      unreadCount: 1,
      items: [
        {
          id: "announcement-1",
          title: "Maintenance notice",
          summary: "Planned maintenance",
          level: "info",
          isRead: false,
        },
      ],
    });
    const queryClient = await renderAppToHome();
    await act(async () => {
      await vi.waitFor(
        () => expect(getAnnouncementInbox).toHaveBeenCalledWith(5),
        { timeout: 3_000 },
      );
      await vi.waitFor(
        () =>
          expect(
            queryClient.getQueryState(["announcements", "inbox"])?.status,
          ).toBe("success"),
        { timeout: 3_000 },
      );
    });
    await waitForUI(() =>
      expect(container.textContent).toContain("Maintenance notice"),
    );

    expect(getAnnouncementInbox).toHaveBeenCalledWith(5);
    const markRead = container.querySelector<HTMLButtonElement>(
      'button[aria-label="标记为已读: Maintenance notice"]',
    );
    expect(markRead).not.toBeNull();
    await act(async () => markRead?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(vi.mocked(markAnnouncementRead).mock.calls[0]?.[0]).toBe(
          "announcement-1",
        ),
      );
    });
  });

  it("distinguishes and retries an unavailable announcement service", async () => {
    vi.mocked(getBootstrap).mockResolvedValueOnce({
      ...bootstrap,
      permissionSnapshot: { permissionKeys: ["system.announcements.view"] },
    });
    vi.mocked(getAnnouncementInbox)
      .mockRejectedValueOnce(
        new ApiError(
          503,
          "upstream_unavailable",
          "Try again later",
          "announcement-request",
        ),
      )
      .mockResolvedValueOnce({ items: [], unreadCount: 0 });
    const queryClient = await renderAppToHome();

    await act(async () => {
      await vi.waitFor(
        () =>
          expect(
            queryClient.getQueryState(["announcements", "inbox"])?.status,
          ).toBe("error"),
        { timeout: 3_000 },
      );
    });
    await waitForUI(() =>
      expect(container.textContent).toContain("公告服务暂时不可用"),
    );
    expect(container.textContent).toContain("请求 ID: announcement-request");

    await act(async () => findButton(container, "重试")?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(getAnnouncementInbox).toHaveBeenCalledTimes(2),
      );
      await vi.waitFor(() =>
        expect(
          queryClient.getQueryState(["announcements", "inbox"])?.status,
        ).toBe("success"),
      );
    });
    await waitForUI(() => expect(container.textContent).toContain("暂无公告"));
  });

  it("retries a failed profile and keeps external identities out of the password form", async () => {
    let rejectProfile: ((reason?: unknown) => void) | undefined;
    let resolveProfile:
      ((profile: Awaited<ReturnType<typeof getProfile>>) => void) | undefined;
    const externalProfile = {
      userId: "user-1",
      username: "admin",
      displayName: "Admin",
      email: "admin@soha.local",
      status: "active",
      roles: [],
      teams: [],
      projects: [],
      tags: [],
      identities: [
        {
          providerType: "oidc",
          providerId: "corp-oidc",
          displayName: "Corporate OIDC",
        },
      ],
    };
    vi.mocked(getProfile)
      .mockImplementationOnce(
        () =>
          new Promise((_, reject) => {
            rejectProfile = reject;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveProfile = resolve;
          }),
      );
    const queryClient = await renderAppToHome();

    await clickNavigation("个人资料");
    await act(async () => {
      await vi.waitFor(() => expect(getProfile).toHaveBeenCalledTimes(1));
      expect(rejectProfile).toBeTypeOf("function");
      rejectProfile?.(new Error("offline"));
      await vi.waitFor(() =>
        expect(queryClient.getQueryState(["auth", "profile"])?.status).toBe(
          "error",
        ),
      );
    });
    await act(async () => {
      await vi.waitFor(() =>
        expect(container.textContent).toContain("无法连接服务"),
      );
    });
    await act(async () => {
      await vi.waitFor(() =>
        expect(findButton(container, "重试")).not.toBeNull(),
      );
    });
    const retry = findButton(container, "重试");
    await act(async () =>
      retry?.dispatchEvent(
        new MouseEvent("click", { bubbles: true, cancelable: true }),
      ),
    );
    await act(async () => {
      await vi.waitFor(() => expect(getProfile).toHaveBeenCalledTimes(2));
      expect(resolveProfile).toBeTypeOf("function");
      resolveProfile?.(externalProfile);
      await vi.waitFor(() =>
        expect(queryClient.getQueryState(["auth", "profile"])?.status).toBe(
          "success",
        ),
      );
    });
    await act(async () => {
      await vi.waitFor(() =>
        expect(container.textContent).toContain("Corporate OIDC"),
      );
    });

    expect(container.textContent).toContain("此账号没有本地密码身份");
    expect(
      container.querySelector('input[autocomplete="current-password"]'),
    ).toBeNull();
  });

  it("updates only editable profile fields and changes a local password", async () => {
    const profile = {
      userId: "user-1",
      username: "admin",
      displayName: "Admin",
      email: "admin@soha.local",
      phone: "13800000000",
      avatarUrl: "https://example.com/avatar.png",
      avatarFit: "contain",
      status: "active",
      roles: ["admin"],
      teams: [],
      projects: [],
      tags: [],
      identities: [
        {
          providerType: "password",
          providerId: "local",
          displayName: "Password",
        },
      ],
    };
    const updated = { ...profile, displayName: "Updated Admin" };
    vi.mocked(getProfile).mockResolvedValue(profile);
    vi.mocked(updateProfile).mockResolvedValueOnce(updated);
    const queryClient = await renderAppToHome();
    await clickNavigation("个人资料");
    await act(async () => {
      await vi.waitFor(
        () =>
          expect(queryClient.getQueryState(["auth", "profile"])?.status).toBe(
            "success",
          ),
        { timeout: 3_000 },
      );
    });
    await waitForUI(() =>
      expect(
        container.querySelector('input[autocomplete="name"]'),
      ).not.toBeNull(),
    );
    expect(container.textContent).toContain("完整显示");

    await setInput(
      container.querySelector('input[autocomplete="name"]'),
      updated.displayName,
    );
    await act(async () => findButton(container, "保存")?.click());
    await act(async () => {
      await vi.waitFor(() => expect(updateProfile).toHaveBeenCalledOnce());
    });
    expect(vi.mocked(updateProfile).mock.calls[0]?.[0]).toEqual({
      displayName: updated.displayName,
      email: profile.email,
      phone: profile.phone,
      avatarUrl: profile.avatarUrl,
      avatarFit: profile.avatarFit,
    });
    expect(useAppStore.getState().session?.user.displayName).toBe(
      updated.displayName,
    );

    await setInput(
      container.querySelector('input[autocomplete="current-password"]'),
      "current-secret",
    );
    const newPasswordInputs = container.querySelectorAll<HTMLInputElement>(
      'input[autocomplete="new-password"]',
    );
    await setInput(newPasswordInputs.item(0), "new-password");
    await setInput(newPasswordInputs.item(1), "different-password");
    await act(async () => findButton(container, "修改密码")?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(document.body.textContent).toContain("两次输入的新密码不一致"),
      );
    });
    expect(changePassword).not.toHaveBeenCalled();

    await setInput(newPasswordInputs.item(1), "new-password");
    await act(async () => findButton(container, "修改密码")?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(changePassword).toHaveBeenCalledWith(
          "current-secret",
          "new-password",
        ),
      );
    });
    await act(async () => {
      await vi.waitFor(() =>
        expect(
          container.querySelector<HTMLInputElement>(
            'input[autocomplete="current-password"]',
          )?.value,
        ).toBe(""),
      );
    });
  });

  it("saves a new Server while offline and clears the old session", async () => {
    await renderAppToHome();
    await clickNavigation("设置");
    vi.mocked(checkServer).mockResolvedValueOnce({
      status: "offline",
      serverUrl: "https://new-soha.example.com",
      code: "server_unreachable",
    });
    vi.mocked(configureServer).mockResolvedValueOnce({
      ...hostState,
      serverUrl: "https://new-soha.example.com",
      configurationSource: "saved",
    });

    await act(async () => {
      await vi.waitFor(() =>
        expect(findButton(container, "编辑连接")).not.toBeNull(),
      );
    });
    const changeServer = findButton(container, "编辑连接");
    await act(async () => changeServer?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(document.querySelector(".ant-modal input")).not.toBeNull(),
      );
    });
    const input = document.querySelector<HTMLInputElement>(".ant-modal input");
    await act(async () => {
      const setValue = Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        "value",
      )?.set;
      setValue?.call(input, "https://new-soha.example.com");
      input?.dispatchEvent(new Event("input", { bubbles: true }));
    });
    const confirm = document.querySelector<HTMLButtonElement>(
      ".ant-modal .ant-btn-primary",
    );
    expect(confirm).not.toBeNull();
    await act(async () => confirm?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(configureServer).toHaveBeenCalledWith(
          "https://new-soha.example.com",
        ),
      );
    });

    expect(prepareServerSwitch).not.toHaveBeenCalled();
    expect(useAppStore.getState().session).toBeNull();
    expect(document.body.textContent).toContain("登录");
  });

  it("clears the old session before activating a validated Server switch", async () => {
    const queryClient = await renderAppToHome();
    queryClient.setQueryData(["private"], { secret: true });
    await clickNavigation("设置");
    const nextConnection = {
      status: "online" as const,
      serverUrl: "https://new-soha.example.com",
    };
    vi.mocked(checkServer).mockResolvedValueOnce(nextConnection);
    vi.mocked(prepareServerSwitch).mockResolvedValueOnce({
      activationToken: "activate-new-server",
      connection: nextConnection,
    });
    vi.mocked(activateServerSwitch).mockResolvedValueOnce({
      ...hostState,
      serverUrl: nextConnection.serverUrl,
      configurationSource: "runtime",
    });

    await act(async () => {
      await vi.waitFor(() =>
        expect(findButton(container, "编辑连接")).not.toBeNull(),
      );
    });
    await act(async () => findButton(container, "编辑连接")?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(document.querySelector(".ant-modal input")).not.toBeNull(),
      );
    });
    await setInput(
      document.querySelector(".ant-modal input"),
      nextConnection.serverUrl,
    );
    await waitForUI(() => {
      expect(document.body.textContent).toContain(hostState.serverUrl);
      expect(document.body.textContent).toContain(nextConnection.serverUrl);
      expect(document.body.textContent).toContain("新服务器");
    });
    const confirm = document.querySelector<HTMLButtonElement>(
      ".ant-modal .ant-btn-primary",
    );
    await act(async () => confirm?.click());
    await act(async () => {
      await vi.waitFor(() =>
        expect(activateServerSwitch).toHaveBeenCalledOnce(),
      );
      await vi.waitFor(() => expect(getLoginOptions).toHaveBeenCalledOnce());
      await vi.waitFor(() => expect(getAuthProviders).toHaveBeenCalledOnce());
      await vi.waitFor(() =>
        expect(
          queryClient.getQueryState([
            "auth",
            "login-options",
            useAppStore.getState().host?.serverUrl,
          ])?.status,
        ).toBe("success"),
      );
      await vi.waitFor(() =>
        expect(
          queryClient.getQueryState([
            "auth",
            "providers",
            useAppStore.getState().host?.serverUrl,
          ])?.status,
        ).toBe("success"),
      );
    });

    expect(prepareServerSwitch).toHaveBeenCalledWith(
      nextConnection.serverUrl,
      "access-token",
    );
    expect(activateServerSwitch).toHaveBeenCalledWith("activate-new-server");
    expect(useAppStore.getState().host?.serverUrl).toBe(
      nextConnection.serverUrl,
    );
    expect(useAppStore.getState().session).toBeNull();
    expect(queryClient.getQueryData(["private"])).toBeUndefined();
    expect(invalidateServerRequests).toHaveBeenCalled();
  });

  it("keeps old credentials cleared when Server activation fails", async () => {
    const queryClient = await renderAppToHome();
    queryClient.setQueryData(["private"], { secret: true });
    await clickNavigation("设置");
    const nextConnection = {
      status: "online" as const,
      serverUrl: "https://new-soha.example.com",
    };
    vi.mocked(checkServer)
      .mockResolvedValueOnce(nextConnection)
      .mockResolvedValueOnce({
        status: "online",
        serverUrl: hostState.serverUrl,
      });
    vi.mocked(prepareServerSwitch).mockResolvedValueOnce({
      activationToken: "activate-new-server",
      connection: nextConnection,
    });
    vi.mocked(activateServerSwitch).mockRejectedValueOnce(
      new Error("activation failed"),
    );

    await act(async () => findButton(container, "编辑连接")?.click());
    await waitForUI(() =>
      expect(document.querySelector(".ant-modal input")).not.toBeNull(),
    );
    await setInput(
      document.querySelector(".ant-modal input"),
      nextConnection.serverUrl,
    );
    await act(async () =>
      document
        .querySelector<HTMLButtonElement>(".ant-modal .ant-btn-primary")
        ?.click(),
    );
    await waitForUI(() => expect(container.textContent).toContain("登录 Soha"));

    expect(getHostState).toHaveBeenCalledTimes(2);
    expect(useAppStore.getState().host?.serverUrl).toBe(hostState.serverUrl);
    expect(useAppStore.getState().session).toBeNull();
    expect(queryClient.getQueryData(["private"])).toBeUndefined();
  });

  it("provides a skip link and moves focus to main content after navigation", async () => {
    await renderAppToHome();
    const skipLink = container.querySelector<HTMLAnchorElement>("a.skip-link");
    const main = container.querySelector<HTMLElement>("#main-content");

    expect(skipLink?.getAttribute("href")).toMatch(/#main-content$/);
    expect(skipLink?.textContent).toBe("跳到主内容");
    expect(main?.getAttribute("tabindex")).toBe("-1");

    await clickNavigation("个人资料");
    await waitForUI(() =>
      expect(container.querySelector(".page > h1")?.textContent).toBe(
        "个人资料",
      ),
    );

    expect(document.activeElement).toBe(main);
  });

  it("keeps page names accessible without repeating navigation headings", async () => {
    await renderAppToHome();

    for (const pageName of ["个人资料", "设置", "软件库"]) {
      await clickNavigation(pageName);
      await waitForUI(() =>
        expect(container.querySelector(".page > h1")?.textContent).toBe(
          pageName,
        ),
      );
      expect(
        container
          .querySelector(".page > h1")
          ?.classList.contains("visually-hidden"),
      ).toBe(true);
      expect(container.querySelector(".page-heading")).toBeNull();
    }
  });

  it("keeps a managed Server fixed, persists appearance preferences, and reports updates unavailable", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      configurationSource: "environment",
      managedByEnvironment: true,
    });
    await renderAppToHome();
    await clickNavigation("设置");
    await act(async () => {
      await vi.waitFor(() =>
        expect(container.textContent).toContain("环境变量管理"),
      );
    });

    expect(findButton(container, "编辑连接")).toBeNull();
    expect(container.textContent).toContain("连接服务器");
    expect(container.textContent).toContain("当前构建未配置签名更新源");
    expect(findButton(container, "检查更新")?.disabled).toBe(true);
    expect(findButton(container, "配置同步")?.disabled).toBe(true);
    expect(
      findButton(container, "检查更新")?.closest(".ant-descriptions"),
    ).toBeNull();
    expect(
      Array.from(container.querySelectorAll(".ant-segmented-item")).map(
        (item) => item.textContent?.trim(),
      ),
    ).toEqual(
      expect.arrayContaining(["跟随系统", "浅色", "深色", "标准", "紧凑"]),
    );
    await clickSegmentedOption("深色");
    await clickSegmentedOption("紧凑");
    await clickSegmentedOption("English");
    await act(async () => {
      await vi.waitFor(() =>
        expect(useAppStore.getState().themeMode).toBe("dark"),
      );
      await vi.waitFor(() =>
        expect(useAppStore.getState().locale).toBe("en_US"),
      );
      await vi.waitFor(() =>
        expect(useAppStore.getState().portalCardSize).toBe("compact"),
      );
    });
    expect(container.textContent).toContain("Appearance and language");
    expect(container.textContent).toContain("Connected server");
    expect(container.textContent).not.toContain("外观与语言");
    await clickNavigation("Home");
    await waitForUI(() =>
      expect(container.textContent).toContain(
        "Review the current server status",
      ),
    );
    expect(container.textContent).not.toContain("查看当前服务状态");
    await clickNavigation("Profile");
    await waitForUI(() =>
      expect(container.querySelector(".page > h1")?.textContent).toBe(
        "Profile",
      ),
    );
    expect(container.textContent).not.toContain("View and update your profile");
    expect(container.textContent).not.toContain("查看和更新你的个人资料");
    const persisted = localStorage.getItem("soha-app-preferences") || "";
    expect(persisted).toContain("dark");
    expect(persisted).toContain("en_US");
    expect(persisted).toContain("compact");
  });

  it("waits for a managed VPN profile instead of offering local mode or scope inputs", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState, app: { ...hostState.app, platform: "windows", arch: "amd64" },
    });
    await renderAppToHome();
    await clickNetworkTab("VPN");
    await waitForUI(() => expect(container.textContent).toContain("等待组织连接配置"));
    expect(container.querySelector(".vpn-panel input")).toBeNull();
    expect(container.querySelector(".vpn-panel .ant-segmented")).toBeNull();
    const button = container.querySelector<HTMLButtonElement>('button[aria-label="连接内网"]');
    expect(button?.disabled).toBe(true);
    await act(async () => button?.click());
    expect(connectNetwork).not.toHaveBeenCalled();
  });

  it("starts Windows onboarding after device registration and shows pending approval", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState, app: { ...hostState.app, platform: "windows", arch: "amd64" },
    });
    vi.mocked(endpointOnboarding).mockResolvedValue({ state: "pending" });
    vi.mocked(getNetworkStatus).mockResolvedValue({ ...disconnectedNetworkStatus, state: "awaiting_enrollment" });
    await renderAppToHome();
    await clickNetworkTab("VPN");
    await waitForUI(() => expect(container.textContent).toContain("入网申请已提交，正在等待管理员审批。"));
    expect(endpointOnboarding).toHaveBeenCalledWith("sync", "access-token", expect.any(AbortSignal));
    expect(vi.mocked(registerEndpointDevice).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(endpointOnboarding).mock.invocationCallOrder[0]);
    expect(container.querySelector(".vpn-panel")).toBeNull();
  });

  it("retries device registration after the native account handoff succeeds", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState, app: { ...hostState.app, platform: "windows", arch: "amd64" },
    });
    vi.mocked(registerEndpointDevice).mockRejectedValueOnce(new ApiError(409, "conflict", "Device is already registered"));
    vi.mocked(endpointOnboarding).mockResolvedValueOnce({ state: "working" }).mockResolvedValue({ state: "pending" });
    await renderAppToHome();
    await waitForUI(() => expect(endpointOnboarding).toHaveBeenCalledWith("sync", "access-token", expect.any(AbortSignal)));

    expect(endpointOnboarding).toHaveBeenNthCalledWith(1, "handoff", "access-token", expect.any(AbortSignal));
    const [firstRegistration, secondRegistration] = vi.mocked(registerEndpointDevice).mock.invocationCallOrder;
    const [handoff, sync] = vi.mocked(endpointOnboarding).mock.invocationCallOrder;
    expect(firstRegistration).toBeLessThan(handoff);
    expect(handoff).toBeLessThan(secondRegistration);
    expect(secondRegistration).toBeLessThan(sync);
  });

  it("keeps polling onboarding while the service recovers the certificates", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    try {
      vi.mocked(endpointOnboarding)
        .mockResolvedValueOnce({ state: "recovery_required" })
        .mockResolvedValue({ state: "enrolled" });
      const queryClient = await renderAppToHome();
      const key = ["endpoint-onboarding", hostState.serverUrl, hostState.app.deviceId, principal.userId];
      await waitForUI(() => expect(queryClient.getQueryData(key)).toEqual({ state: "recovery_required" }));
      await act(async () => vi.advanceTimersByTime(15_000));
      await waitForUI(() => expect(queryClient.getQueryData(key)).toEqual({ state: "enrolled" }));
    } finally {
      vi.useRealTimers();
    }
  });

  it("connects macOS Auto using only the server intent and keeps scope out of native input", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({...hostState,app:{...hostState.app,platform:"darwin"}});
    vi.mocked(getVPNConnectionOptions).mockResolvedValue([{profileId:"office",profileRevision:1,name:"企业办公网络",siteId:"site-1",networkSpaceId:"space-1",mode:"external_vpn_ztna",allowManualSelection:true,selectionPolicyId:"policy-1",selectionPolicyRevision:1,selectionStrategy:"latency",available:true,reasonCode:"",candidates:[{gatewayId:"gateway-a",name:"A 地",region:"A",providerCode:"isp-a",providerName:"电信",available:true,reasonCode:"",priority:100}]}]);
    await renderAppToHome();
    await clickNetworkTab("VPN");
    await waitForUI(() => expect(container.textContent).toContain("企业办公网络"));
    const button=container.querySelector<HTMLButtonElement>('button[aria-label="连接内网"]');
    await waitForUI(() => expect(button?.disabled).toBe(false));
    await act(async () => button?.click());
    await waitForUI(() => expect(connectNetwork).toHaveBeenCalledOnce());
    expect(createVPNIntent).toHaveBeenCalledWith({deviceId:disconnectedNetworkStatus.deviceId,profileId:"office",selection:"auto"});
    expect(connectNetwork).toHaveBeenCalledWith({intentId:"intent-1",intentToken:"opaque-token",requestId:expect.any(String)});
    expect(localStorage.getItem("soha-app-preferences")||"").not.toContain("opaque-token");
  });

  it("shows the VPN connection summary and disconnects the existing session", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState, app: { ...hostState.app, platform: "windows", arch: "amd64" },
    });
    vi.mocked(getNetworkStatus).mockResolvedValue({
      ...disconnectedNetworkStatus, state: "connected", sessionId: "session-1",
      mode: "external_vpn_ztna", gatewayId: "gateway-1",
    });
    await renderAppToHome();
    await clickNetworkTab("VPN");
    await waitForUI(() => expect(container.textContent).toContain("隧道 IP"));
    expect(container.querySelector(".vpn-panel .ant-segmented")).toBeNull();
    expect(container.textContent).toContain("gateway-1");
    vi.mocked(getNetworkStatus).mockResolvedValue(disconnectedNetworkStatus);
    await act(async () => container.querySelector<HTMLButtonElement>('button[aria-label="断开连接"]')?.click());
    await waitForUI(() => expect(disconnectNetwork).toHaveBeenCalledOnce());
    await waitForUI(() => expect(container.textContent).toContain("等待组织连接配置"));
  });

  it("keeps the active VPN profile when opening the server picker again", async () => {
    const profiles = ["office", "engineering"].map((id) => ({
      profileId: id, profileRevision: 1, name: id, siteId: "site-1",
      networkSpaceId: "space-1", mode: "external_vpn_ztna" as const, allowManualSelection: true,
      selectionPolicyId: "policy-1", selectionPolicyRevision: 1, selectionStrategy: "latency" as const,
      available: true, reasonCode: "",
      candidates: [{ gatewayId: id + "-gateway", name: id + " gateway", region: "A",
        providerCode: "isp", providerName: "Demo ISP", available: true, reasonCode: "", priority: 100 }],
    }));
    vi.mocked(getVPNConnectionOptions).mockResolvedValue(profiles);
    vi.mocked(getNetworkStatus).mockResolvedValue({
      ...disconnectedNetworkStatus, state: "connected", sessionId: "session-1",
      profileId: "engineering", gatewayId: "engineering-gateway", selection: "manual",
    });
    await renderAppToHome();
    await clickNetworkTab("VPN");
    await clickSegmentedOption("Wi-Fi");
    await clickSegmentedOption("VPN");
    const picker = () => container.querySelector<HTMLButtonElement>('button[aria-label="当前服务器 · engineering gateway"]');
    await waitForUI(() => expect(picker()).not.toBeNull());
    await act(async () => picker()?.click());
    await waitForUI(() => expect(document.querySelector<HTMLInputElement>('input[value="engineering-gateway"]')?.checked).toBe(true));
    expect(document.querySelector('input[value="office-gateway"]')).toBeNull();
    await act(async () => findButton(document.body, "确认切换")?.click());
    await waitForUI(() => expect(createVPNIntent).toHaveBeenCalledWith({
      deviceId: disconnectedNetworkStatus.deviceId, profileId: "engineering",
      selection: "manual", gatewayId: "engineering-gateway",
    }));
  });

  it("keeps VPN cleanup available after a failed disconnect", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState, app: { ...hostState.app, platform: "windows" },
    });
    vi.mocked(getNetworkStatus).mockResolvedValue({
      ...disconnectedNetworkStatus, state: "degraded", diagnostic: "disconnect_incomplete",
    });
    vi.mocked(disconnectNetwork).mockRejectedValueOnce(new HostError(409, "network_operation_failed", "Disconnect failed"));
    await renderAppToHome();
    await clickNetworkTab("VPN");
    await waitForUI(() => expect(container.querySelector<HTMLButtonElement>('button[aria-label="断开连接"]')?.disabled).toBe(false));
    const statusReads = vi.mocked(getNetworkStatus).mock.calls.length;
    await act(async () => container.querySelector<HTMLButtonElement>('button[aria-label="断开连接"]')?.click());
    await waitForUI(() => expect(container.textContent).toContain("Disconnect failed"));
    await waitForUI(() => expect(container.querySelector<HTMLButtonElement>('button[aria-label="断开连接"]')?.disabled).toBe(false));
    expect(container.textContent).toContain("disconnect_incomplete");
    await waitForUI(() => expect(getNetworkStatus).toHaveBeenCalledTimes(statusReads + 1));
    expect(connectNetwork).not.toHaveBeenCalled();
    expect(createVPNIntent).not.toHaveBeenCalled();
  });

  it.each([
    ["failed", "unavailable", "—"],
    ["exited", "available", "0"],
  ])("allows Mihomo start after %s and reflects %s connection sampling", async (state, capability, count) => {
    const control = { name: "process_control", state: "available" };
    const running = {
      ...proxyWorkbench, process: { ...proxyWorkbench.process, state: "running" },
      capabilities: [control, { name: "connections", state: capability }],
    };
    vi.mocked(proxyStatus).mockResolvedValueOnce({
      ...proxyWorkbench, process: { ...proxyWorkbench.process, state }, capabilities: [control],
    }).mockResolvedValue(running);
    vi.mocked(proxyAction).mockResolvedValue(running);
    await renderAppToHome();
    await clickNetworkTab("上网代理");
    await waitForUI(() => expect(findButton(container, "开启")?.disabled).toBe(false));
    await act(async () => findButton(container, "开启")?.click());
    expect(proxyAction).toHaveBeenCalledWith({ kind: "start" });
    const activeCount = () => container.querySelector(".proxy-traffic-metric:last-child strong")?.textContent;
    await waitForUI(() => expect(findButton(container, "关闭")?.disabled).toBe(false));
    expect(activeCount()).toBe(count);
  });

  it("configures an App-owned mihomo subscription without retaining its URL", async () => {
    const subscriptionUrl =
      "https://subscriptions.example.test/private?token=secret";
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      app: { ...hostState.app, platform: "windows", arch: "amd64" },
    });
    vi.mocked(getNetworkStatus).mockResolvedValue({
      ...disconnectedNetworkStatus,
      state: "connected",
      mihomoMode: "app_subscription",
      mihomoProfileId: "mihomo-1",
      mihomoProfileRevision: 1,
    });

    await renderAppToHome();
    await clickNetworkTab("上网代理");
    await act(async () => container.querySelector<HTMLElement>(".proxy-workbench + details > summary")?.click());
    await waitForUI(() =>
      expect(container.textContent).toContain("尚未配置订阅"),
    );
    const input = container.querySelector<HTMLInputElement>("#subscriptionUrl");
    await setInput(input, subscriptionUrl);
    await act(async () => findButton(container, "保存并加载订阅")?.click());

    await waitForUI(() =>
      expect(configureMihomoApp).toHaveBeenCalledWith(subscriptionUrl),
    );
    await waitForUI(() =>
      expect(
        container.querySelector<HTMLInputElement>("#subscriptionUrl")?.value,
      ).toBe(""),
    );
    expect(container.textContent).not.toContain(subscriptionUrl);
  });

  it("checks for updates once while a request is pending and reports success", async () => {
    let resolveCheck:
      ((result: typeof disabledUpdateStatus) => void) | undefined;
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      app: { ...hostState.app, updateSupported: true, updateState: "idle" },
    });
    vi.mocked(getUpdateStatus).mockResolvedValueOnce({
      ...disabledUpdateStatus,
      supported: true,
      installMode: "self",
      state: "idle",
    });
    vi.mocked(checkForUpdates).mockReturnValueOnce(
      new Promise((resolve) => {
        resolveCheck = resolve;
      }),
    );

    await renderAppToHome();
    await clickNavigation("设置");
    const checkButton = findButton(container, "检查更新");
    expect(checkButton?.classList.contains("ant-btn-sm")).toBe(false);
    expect(checkButton?.closest(".ant-descriptions")).toBeNull();
    expect(
      checkButton
        ?.closest(".ant-space")
        ?.contains(findButton(container, "打开日志目录") || null),
    ).toBe(true);
    expect(
      checkButton
        ?.closest(".ant-space")
        ?.contains(findButton(container, "配置同步") || null),
    ).toBe(true);
    await act(async () => checkButton?.click());
    await waitForUI(() => expect(checkButton?.disabled).toBe(true));
    checkButton?.click();

    expect(checkForUpdates).toHaveBeenCalledOnce();
    expect(installUpdate).not.toHaveBeenCalled();
    await act(async () => resolveCheck?.(disabledUpdateStatus));
    await waitForUI(() =>
      expect(document.body.textContent).toContain("当前已是最新版本"),
    );
  });

  it("shows an update banner and installs only after the user clicks", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      app: { ...hostState.app, updateSupported: true, updateState: "idle" },
    });
    vi.mocked(getUpdateStatus).mockResolvedValue(availableUpdateStatus);
    vi.mocked(installUpdate).mockResolvedValue({
      ...availableUpdateStatus,
      state: "ready",
    });

    await renderAppToHome();
    await waitForUI(() =>
      expect(container.textContent).toContain("发现新版本 0.2.1"),
    );
    expect(
      container.querySelector(".nav-update-badge .ant-badge-dot"),
    ).not.toBeNull();
    expect(installUpdate).not.toHaveBeenCalled();

    await act(async () => findButton(container, "立即更新")?.click());
    await waitForUI(() => expect(installUpdate).toHaveBeenCalledOnce());
    expect(checkForUpdates).not.toHaveBeenCalled();

    await waitForUI(() =>
      expect(container.textContent).not.toContain("发现新版本 0.2.1"),
    );
    expect(
      container.querySelector(".nav-update-badge .ant-badge-dot"),
    ).toBeNull();
  });

  it("dismisses the update banner for the current session", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      app: { ...hostState.app, updateSupported: true, updateState: "idle" },
    });
    vi.mocked(getUpdateStatus).mockResolvedValue(availableUpdateStatus);

    await renderAppToHome();
    await waitForUI(() =>
      expect(container.textContent).toContain("发现新版本 0.2.1"),
    );

    const close = container.querySelector<HTMLButtonElement>(
      ".update-banner .ant-alert-close-icon",
    );
    expect(close).not.toBeNull();
    await act(async () => close?.click());
    expect(container.textContent).not.toContain("发现新版本 0.2.1");
  });

  it("does not offer an install action for a disabled update target", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      app: { ...hostState.app, updateSupported: true, updateState: "idle" },
    });
    vi.mocked(getUpdateStatus).mockResolvedValue({
      ...availableUpdateStatus,
      installMode: "disabled",
    });

    await renderAppToHome();
    await waitForUI(() =>
      expect(container.textContent).toContain("发现新版本 0.2.1"),
    );
    expect(findButton(container, "立即更新")).toBeNull();
    expect(findButton(container, "查看发布页")).toBeNull();
    expect(installUpdate).not.toHaveBeenCalled();
  });

  it("opens the release page for external updates without starting installation", async () => {
    const external = {
      ...availableUpdateStatus,
      installMode: "external" as const,
      downloadMode: "full" as const,
    };
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      app: {
        ...hostState.app,
        platform: "linux",
        arch: "amd64",
        updateSupported: true,
        updateState: "idle",
      },
    });
    vi.mocked(getUpdateStatus).mockResolvedValue(external);

    await renderAppToHome();
    await waitForUI(() =>
      expect(container.textContent).toContain("发现新版本 0.2.1"),
    );
    await act(async () => findButton(container, "查看发布页")?.click());

    expect(openBrowserURL).toHaveBeenCalledWith(external.releaseURL);
    expect(installUpdate).not.toHaveBeenCalled();
  });

  it("reports update check errors with the Host request ID", async () => {
    vi.mocked(getHostState).mockResolvedValueOnce({
      ...hostState,
      app: { ...hostState.app, updateSupported: true, updateState: "idle" },
    });
    vi.mocked(getUpdateStatus).mockResolvedValueOnce({
      ...disabledUpdateStatus,
      supported: true,
      installMode: "self",
      state: "idle",
    });
    vi.mocked(checkForUpdates).mockRejectedValueOnce(
      new HostError(
        502,
        "update_check_failed",
        "更新服务不可用",
        "update-request-502",
      ),
    );

    await renderAppToHome();
    await clickNavigation("设置");
    await act(async () => findButton(container, "检查更新")?.click());

    await waitForUI(() =>
      expect(document.body.textContent).toContain(
        "更新服务不可用 (请求 ID: update-request-502)",
      ),
    );
  });

  it("lists compatible software and cancels before starting an install", async () => {
    vi.mocked(listSoftware).mockResolvedValueOnce({ items: [softwarePackage] });

    await renderAppToHome();
    await clickNavigation("软件库");
    await waitForUI(() =>
      expect(container.textContent).toContain("Soha Agent"),
    );

    expect(listSoftware).toHaveBeenCalledWith("access-token");
    expect(container.textContent).toContain("OpenSoha");
    expect(container.textContent).toContain("1.2.3");
    expect(container.textContent).toContain("适用于当前设备");
    await act(async () => findButton(container, "安装")?.click());
    await waitForUI(() =>
      expect(document.querySelector(".ant-modal")).not.toBeNull(),
    );
    expect(document.querySelector(".ant-modal")?.textContent).toContain(
      "下载、校验并打开系统安装器",
    );
    expect(document.querySelector(".ant-modal")?.textContent).toContain(
      "不会静默安装或提权",
    );
    await act(async () =>
      findButton(document.querySelector(".ant-modal")!, "取消")?.click(),
    );

    expect(installSoftware).not.toHaveBeenCalled();
  });

  it("shows an empty state when no software matches the current device", async () => {
    await renderAppToHome();
    await clickNavigation("软件库");

    await waitForUI(() =>
      expect(container.textContent).toContain("当前没有适用于此设备的软件"),
    );
  });

  it("retries an unavailable software catalog", async () => {
    vi.mocked(listSoftware)
      .mockRejectedValueOnce(
        new HostError(503, "catalog_unavailable", "软件目录暂不可用"),
      )
      .mockResolvedValueOnce({ items: [softwarePackage] });

    await renderAppToHome();
    await clickNavigation("软件库");
    await waitForUI(() =>
      expect(container.textContent).toContain("软件目录暂不可用"),
    );
    await act(async () => findButton(container, "重试")?.click());

    await waitForUI(() =>
      expect(container.textContent).toContain("Soha Agent"),
    );
    expect(listSoftware).toHaveBeenCalledTimes(2);
  });

  it("confirms an install, reports progress, and stops polling when completed", async () => {
    vi.mocked(listSoftware).mockResolvedValueOnce({ items: [softwarePackage] });
    vi.mocked(getSoftwareTask)
      .mockResolvedValueOnce({
        task: {
          ...queuedSoftwareTask,
          state: "downloading",
          progress: 42,
          message: "正在下载安装包",
        },
      })
      .mockResolvedValueOnce({
        task: {
          ...queuedSoftwareTask,
          state: "completed",
          progress: 100,
          message: "安装器已打开",
        },
      });

    await renderAppToHome();
    await clickNavigation("软件库");
    await waitForUI(() =>
      expect(container.textContent).toContain("Soha Agent"),
    );
    await act(async () => findButton(container, "安装")?.click());
    await waitForUI(() =>
      expect(document.querySelector(".ant-modal")).not.toBeNull(),
    );
    await act(async () =>
      document
        .querySelector<HTMLButtonElement>(".ant-modal .ant-btn-primary")
        ?.click(),
    );

    expect(installSoftware).toHaveBeenCalledWith("soha-agent", "access-token");
    await waitForUI(() =>
      expect(
        container.querySelector(".ant-progress")?.getAttribute("aria-valuenow"),
      ).toBe("42"),
    );
    await act(async () => new Promise((resolve) => setTimeout(resolve, 300)));
    expect(container.textContent).toContain("安装器已打开");
    const completedCalls = vi.mocked(getSoftwareTask).mock.calls.length;
    await act(async () => new Promise((resolve) => setTimeout(resolve, 350)));
    expect(getSoftwareTask).toHaveBeenCalledTimes(completedCalls);
  });

  it("shows a failed install task without continuing to poll", async () => {
    vi.mocked(listSoftware).mockResolvedValueOnce({ items: [softwarePackage] });
    vi.mocked(getSoftwareTask).mockResolvedValueOnce({
      task: {
        ...queuedSoftwareTask,
        state: "failed",
        message: "安装包下载或校验失败",
      },
    });

    await renderAppToHome();
    await clickNavigation("软件库");
    await waitForUI(() =>
      expect(container.textContent).toContain("Soha Agent"),
    );
    await act(async () => findButton(container, "安装")?.click());
    await waitForUI(() =>
      expect(document.querySelector(".ant-modal")).not.toBeNull(),
    );
    await act(async () =>
      document
        .querySelector<HTMLButtonElement>(".ant-modal .ant-btn-primary")
        ?.click(),
    );

    await waitForUI(() =>
      expect(container.textContent).toContain("安装包下载或校验失败"),
    );
    expect(
      container.querySelector(".ant-progress")?.getAttribute("aria-label"),
    ).toBe("安装失败");
    expect(getSoftwareTask).toHaveBeenCalledOnce();
  });

  it("localizes Chat, uses distinct nav icons, and gates Portal Inbox & Space Map on identity.portal.view", async () => {
    vi.mocked(getBootstrap).mockResolvedValue({
      user: principal,
      currentUser: principal,
      permissionSnapshot: {
        permissionKeys: ["observe.ai.chat"],
      },
      branding: {},
    });

    await renderAppToHome();
    const navLinks = Array.from(container.querySelectorAll("nav a.nav-item"));
    const navLabels = navLinks.map(
      (link) => link.querySelector("span:last-child")?.textContent?.trim() || "",
    );
    expect(navLabels).toContain("对话");
    expect(navLabels).toContain("Heya");
    expect(navLabels).not.toContain("Chat");
    expect(navLabels).not.toContain("待办收件箱");
    expect(findButton(container, "空间工作台")).toBeNull();

    const iconClassOf = (label: string) => {
      const link = navLinks.find(
        (candidate) =>
          candidate.querySelector("span:last-child")?.textContent?.trim() === label,
      );
      const icon = link?.querySelector(".anticon");
      return Array.from(icon?.classList ?? []).find((name) =>
        name.startsWith("anticon-"),
      );
    };
    expect(iconClassOf("对话")).toBe("anticon-message");
    expect(iconClassOf("Heya")).toBe("anticon-robot");
    expect(iconClassOf("应用门户")).toBe("anticon-appstore");
    expect(iconClassOf("软件库")).toBe("anticon-cloud-download");
    expect(iconClassOf("对话")).not.toBe(iconClassOf("Heya"));
    expect(iconClassOf("应用门户")).not.toBe(iconClassOf("软件库"));

    await act(async () => useAppStore.getState().setLocale("en_US"));
    await waitForUI(() => {
      const enLabels = Array.from(
        container.querySelectorAll("nav .nav-item > span:last-child"),
      ).map((item) => item.textContent?.trim());
      expect(enLabels).toContain("Chat");
      expect(enLabels).toContain("Heya");
    });
  });

  it("opens 3D Space Map in external browser and handles Portal Inbox approvals when identity.portal.view is granted", async () => {
    const actionableItem = {
      id: "inbox-rel-1",
      sourceId: "rel-1",
      category: "delivery" as const,
      subKind: "delivery_plan",
      title: "批准生产发布 orders-api",
      summary: "目标环境 prod-cn-east",
      status: "pending" as const,
      priority: "urgent" as const,
      riskLevel: "high" as const,
      canApprove: true,
      canReject: true,
      requiresReasonOnReject: true,
      targetPath: "/delivery/releases/rel-1",
      createdAt: "2026-12-04T09:00:00Z",
      requesterId: "user-2",
      requesterName: "Bob",
      resourceName: "orders-api",
      environmentOrScope: "prod",
      expectedDigest: "sha256:digest1",
    };

    vi.mocked(getBootstrap).mockResolvedValue({
      user: principal,
      currentUser: principal,
      permissionSnapshot: {
        permissionKeys: ["identity.portal.view"],
      },
      branding: {},
    });
    vi.mocked(listPortalInboxItems).mockResolvedValue({
      items: [actionableItem],
      counts: {
        totalActionable: 3,
        submittedPending: 1,
        delivery: 2,
        appHosting: 1,
        networkAccess: 0,
        heya: 0,
        aiGateway: 0,
      },
      degradedSources: [],
    });
    vi.mocked(decidePortalInboxItem).mockResolvedValue({
      id: "inbox-rel-1",
      category: "delivery",
      decision: "approve",
      status: "approved",
      decidedAt: "2026-12-04T09:10:00Z",
    });

    await renderAppToHome();

    await waitForUI(() => {
      expect(container.querySelector(".nav-inbox-badge")?.textContent).toContain("3");
    });

    const spaceButton = findButton(container, "空间工作台");
    expect(spaceButton).not.toBeNull();
    await act(async () => spaceButton?.click());
    expect(openBrowserURL).toHaveBeenCalledWith(
      "https://soha.example.com/space/office",
    );

    const inboxLink = Array.from(
      container.querySelectorAll<HTMLAnchorElement>("nav a.nav-item"),
    ).find(
      (candidate) =>
        candidate.querySelector(":scope > span:last-child")?.textContent?.trim() ===
        "待办收件箱",
    );
    expect(inboxLink).toBeDefined();
    await act(async () => inboxLink?.click());

    await waitForUI(() =>
      expect(container.textContent).toContain("批准生产发布 orders-api"),
    );
    expect(container.textContent).toContain("Bob");

    await act(async () => findButton(container, "在浏览器查看详情")?.click());
    expect(openBrowserURL).toHaveBeenCalledWith(
      "https://soha.example.com/delivery/releases/rel-1",
    );

    await act(async () => findButton(container, "批准")?.click());
    await waitForUI(() =>
      expect(decidePortalInboxItem).toHaveBeenCalledWith("inbox-rel-1", {
        decision: "approve",
        expectedDigest: "sha256:digest1",
      }),
    );
  });

  it("renders error retry and empty states for Portal Inbox", async () => {
    vi.mocked(getBootstrap).mockResolvedValue({
      user: principal,
      currentUser: principal,
      permissionSnapshot: {
        permissionKeys: ["identity.portal.view"],
      },
      branding: {},
    });
    const emptyInbox = {
      items: [],
      counts: {
        totalActionable: 0,
        submittedPending: 0,
        delivery: 0,
        appHosting: 0,
        networkAccess: 0,
        heya: 0,
        aiGateway: 0,
      },
      degradedSources: [],
    };
    let pageCalls = 0;
    vi.mocked(listPortalInboxItems).mockImplementation(async (params) => {
      if (params?.limit === 1) return emptyInbox;
      pageCalls += 1;
      if (pageCalls === 1) {
        throw new ApiError(503, "unavailable", "收件箱聚合暂不可用");
      }
      return emptyInbox;
    });

    await renderAppToHome();
    const inboxLink = Array.from(
      container.querySelectorAll<HTMLAnchorElement>("nav a.nav-item"),
    ).find(
      (candidate) =>
        candidate.querySelector(":scope > span:last-child")?.textContent?.trim() ===
        "待办收件箱",
    );
    expect(inboxLink).toBeDefined();
    await act(async () => inboxLink?.click());
    await waitForUI(() =>
      expect(container.textContent).toContain("无法加载待办收件箱"),
    );
    expect(container.textContent).toContain("收件箱聚合暂不可用");

    await act(async () => findButton(container, "重试")?.click());
    await waitForUI(() =>
      expect(container.textContent).toContain("当前没有待你处理的审批或协同事项"),
    );
  });
});

async function renderAppToHome() {
  const queryClient = await renderApp();
  await act(async () => {
    await vi.waitFor(() => expect(container.textContent).toContain("首页"), {
      timeout: 3_000,
    });
  });
  return queryClient;
}

async function renderApp(initialEntries?: string[]) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  await act(async () => {
    root.render(
      <ConfigProvider>
        <AntApp>
          <QueryClientProvider client={queryClient}>
            <DesktopApp initialEntries={initialEntries} />
          </QueryClientProvider>
        </AntApp>
      </ConfigProvider>,
    );
  });
  return queryClient;
}

async function waitForLoginQueries(queryClient: QueryClient) {
  await act(async () => {
    await vi.waitFor(() => expect(getLoginOptions).toHaveBeenCalledOnce());
    await vi.waitFor(() => expect(getAuthProviders).toHaveBeenCalledOnce());
    await vi.waitFor(() =>
      expect(
        queryClient.getQueryState([
          "auth",
          "login-options",
          useAppStore.getState().host?.serverUrl,
        ])?.status,
      ).toBe("success"),
    );
    await vi.waitFor(() =>
      expect(
        queryClient.getQueryState([
          "auth",
          "providers",
          useAppStore.getState().host?.serverUrl,
        ])?.status,
      ).toBe("success"),
    );
  });
}

async function clickNavigation(label: string) {
  const link = Array.from(
    container.querySelectorAll<HTMLAnchorElement>("a"),
  ).find((candidate) => candidate.textContent?.trim() === label);
  expect(link).toBeDefined();
  await act(async () => link?.click());
}

async function clickNetworkTab(label: string) {
  await clickNavigation("网络");
  await clickSegmentedOption(label);
}

async function clickSegmentedOption(label: string) {
  const option = Array.from(
    container.querySelectorAll<HTMLElement>(".ant-segmented-item"),
  ).find((candidate) => candidate.textContent?.trim() === label);
  expect(option).toBeDefined();
  await act(async () => option?.click());
}

async function waitForUI(assertion: () => void) {
  await vi.waitFor(
    async () => {
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 0));
      });
      assertion();
    },
    { timeout: 3_000 },
  );
}

function findButton(
  rootElement: ParentNode,
  label: string,
): HTMLButtonElement | null {
  const normalizedLabel = label.replace(/\s+/g, "");
  return (
    Array.from(rootElement.querySelectorAll<HTMLButtonElement>("button")).find(
      (button) =>
        button.textContent?.replace(/\s+/g, "").includes(normalizedLabel),
    ) || null
  );
}

async function setInput(input: HTMLInputElement | null, value: string) {
  expect(input).not.toBeNull();
  await act(async () => {
    const setValue = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    )?.set;
    setValue?.call(input, value);
    input?.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

function useAuthorizedWiFi(...ssids: string[]) {
  vi.mocked(getNetworkAdmissionChoices).mockResolvedValue({
    items: ssids.map((ssid) => ({
      siteId: "site-1", siteName: "上海总部", accessMedium: "wifi", ssid,
      authentication: "radius_802_1x", // gitleaks:allow -- public protocol enum
      accessProfile: "full", policyVersion: 7,
    })),
    bootstrapNetworks: [],
  });
  vi.mocked(getNetworkLinkStatus).mockResolvedValue({ known: true, connected: false, dnsServers: [] });
}

async function chooseAdmissionProfile(ssid: string) {
  const picker = () => container.querySelector('[aria-label="选择 Wi-Fi"]');
  await waitForUI(() => expect(picker()).not.toBeNull());
  expect(picker()?.closest("details")).toBeNull();
  expect(picker()?.compareDocumentPosition(findButton(container, "连接 Wi-Fi")!)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  await act(async () => picker()?.dispatchEvent(new MouseEvent('mousedown', { bubbles: true })));
  await waitForUI(() => expect(Array.from(document.querySelectorAll('.ant-select-item-option')).some((option) => option.textContent?.includes(ssid))).toBe(true));
  const option = Array.from(document.querySelectorAll<HTMLElement>('.ant-select-item-option')).find((item) => item.textContent?.includes(ssid));
  await act(async () => option?.click());
}
