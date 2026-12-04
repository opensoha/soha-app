import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  ApiError,
  buildWebMyAppsURL,
  buildWebPortalPathURL,
  buildWebSpaceURL,
  changePassword,
  createNetworkAccessGrant,
  decidePortalInboxItem,
  deployWorkspaceHostedApp,
  getBootstrap,
  getNetworkAdmissionChoices,
  getNetworkConnectionOptions,
  getPortalApplication,
  getPortalBootstrap,
  getPortalColleagueApps,
  launchPortalApplication,
  listMyHostedApps,
  listPortalInboxItems,
  loginWithProvider,
  loginWithPassword,
  logoutServer,
  registerEndpointDevice,
  requestResponse,
  searchAppHostingAudience,
  setAccessToken,
  setPortalFavorite,
  setSessionListener,
  updateProfile,
  validateExternalHostedAppURL,
} from '@/api'
import {
  checkForUpdates,
  connectNetwork,
  disconnectNetwork,
  getUpdateStatus,
  getHostState,
  getNetworkStatus,
  getSoftwareTask,
  installSoftware,
  installUpdate,
  listSoftware,
  openBrowserURL,
  wailsRequestBodyHeader,
} from '@/native/host'

const principal = {
  userId: 'user-1',
  userName: 'admin',
  email: 'admin@soha.local',
  roles: [],
  teams: [],
  projects: [],
  tags: [],
}

describe('API transport', () => {
  beforeEach(() => {
    vi.stubGlobal('location', new URL('wails://localhost'))
  })

  afterEach(() => {
    setAccessToken(null)
    setSessionListener(null)
    vi.unstubAllGlobals()
  })

  it.each([200, 401])('rejects a late response from a previous server (%i)', async (status) => {
    let complete!: (response: Response) => void
    const fetchMock = vi.fn().mockImplementation(() => new Promise<Response>((resolve) => { complete = resolve }))
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('old-server')
    const request = getBootstrap()
    const result = expect(request).rejects.toMatchObject({ code: 'session_changed' })
    setAccessToken(null)
    setAccessToken('new-server-same-user')
    expect((fetchMock.mock.calls[0][1] as RequestInit).signal?.aborted).toBe(true)
    complete(jsonResponse({ data: { user: principal, currentUser: principal } }, status))
    await result
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('cancels an already-open stream when the server session changes', async () => {
    let input!: ReadableStreamDefaultController<Uint8Array>
    const canceled = vi.fn()
    const source = new ReadableStream<Uint8Array>({ start(controller) { input = controller }, cancel: canceled })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(source)))
    setAccessToken('old-server')
    const response = await requestResponse('/copilot/sessions/session/messages/stream', { method: 'POST', body: '{}' })
    const reader = response.body!.getReader()
    input.enqueue(new TextEncoder().encode('first-event'))
    expect((await reader.read()).done).toBe(false)
    const next = expect(reader.read()).rejects.toMatchObject({ name: 'AbortError' })
    setAccessToken(null)
    setAccessToken('new-server-same-user')
    await next
    expect(canceled).toHaveBeenCalledTimes(1)
  })

  it('preserves caller cancellation with the server-scoped transport signal', async () => {
    const controller = new AbortController()
    const fetchMock = vi.fn().mockImplementation((_path: string, init: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init.signal?.addEventListener('abort', () => reject(new DOMException('Canceled', 'AbortError')), { once: true })
    }))
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('current-server')
    const request = requestResponse('/copilot/agent-runs/run/events', { signal: controller.signal })
    const result = expect(request).rejects.toMatchObject({ name: 'AbortError' })
    controller.abort()
    expect((fetchMock.mock.calls[0][1] as RequestInit).signal?.aborted).toBe(true)
    await result
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('does not install an old refresh result after a server switch', async () => {
    let complete!: (response: Response) => void
    const listener = vi.fn()
    setSessionListener(listener)
    const fetchMock = vi.fn().mockImplementation((path: string) => {
      if (path.endsWith('/auth/refresh')) return new Promise<Response>((resolve) => { complete = resolve })
      return Promise.resolve(jsonResponse({ error: { code: 'unauthorized' } }, 401))
    })
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('old-server')
    const request = getBootstrap()
    const result = expect(request).rejects.toMatchObject({ code: 'session_changed' })
    await vi.waitFor(() => expect(complete).toBeDefined())
    setAccessToken(null)
    setAccessToken('new-server')
    complete(jsonResponse({ data: { user: principal, tokens: { accessToken: 'late-old-server' } } }))
    await result
    expect(listener).not.toHaveBeenCalled()
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('sends password login JSON through the Wails body header', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({
      data: {
        user: principal,
        tokens: {
          accessToken: 'password-access',
          refreshToken: 'http-only-refresh',
          tokenType: 'Bearer',
          expiresIn: 300,
          expiresAt: '2026-08-20T00:00:00Z',
        },
      },
    }))
    vi.stubGlobal('fetch', fetchMock)

    await expect(loginWithPassword('opensoha', 'secret-password')).resolves.toMatchObject({
      accessToken: 'password-access',
    })

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(path).toBe('/api/v1/auth/login')
    expect(decodedRequestBody(init)).toBe('{"login":"opensoha","password":"secret-password"}')
    expect(new Headers(init.headers).get('Content-Type')).toBe('application/json')
  })

  it('registers the local endpoint with the authenticated session', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ data: {} }))
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('device-access')

    await registerEndpointDevice('endpoint-mac-1', {
      name: 'MacBook Pro',
      hostname: 'macbook.local',
      platform: 'darwin',
      deviceType: 'laptop',
      reportedFacts: {
        osName: 'macOS',
        osVersion: '15.6.1',
        architecture: 'arm64',
        agentVersion: '0.2.0',
        collectedAt: '2026-09-03T09:00:00Z',
        networkInterfaces: [],
      },
    })

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(path).toBe('/api/v1/network-access/devices/endpoint-mac-1/registration')
    expect(init.method).toBe('PUT')
    expect(new Headers(init.headers).get('Authorization')).toBe('Bearer device-access')
    expect(JSON.parse(decodedRequestBody(init))).toEqual({
      name: 'MacBook Pro',
      hostname: 'macbook.local',
      platform: 'darwin',
      deviceType: 'laptop',
      reportedFacts: {
        osName: 'macOS',
        osVersion: '15.6.1',
        architecture: 'arm64',
        agentVersion: '0.2.0',
        collectedAt: '2026-09-03T09:00:00Z',
        networkInterfaces: [],
      },
    })
  })

  it('loads only typed Wi-Fi and wired connection options for the local endpoint', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({
      items: [
        {
          siteId: 'site-1',
          siteName: 'Shanghai HQ',
          accessMedium: 'wifi',
          ssid: 'Soha-Staff',
          authentication: 'radius_802_1x', // gitleaks:allow -- public protocol enum
          accessProfile: 'full',
          policyVersion: 7,
        },
        {
          siteId: 'site-1',
          siteName: 'Shanghai HQ',
          accessMedium: 'wired',
          authentication: 'radius_802_1x', // gitleaks:allow -- public protocol enum
          accessProfile: 'restricted',
          policyVersion: 7,
        },
      ],
    }))
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('device-access')

    await expect(getNetworkConnectionOptions('endpoint-mac-1')).resolves.toHaveLength(2)
    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(path).toBe('/api/v1/network-access/connection-options?deviceId=endpoint-mac-1')
    expect(new Headers(init.headers).get('Authorization')).toBe('Bearer device-access')
  })

  it('opts into bootstrap metadata and scoped NAS session readback', async () => {
    const payload = {
      items: [{
        siteId: 'site-1',
        siteName: 'Shanghai HQ',
        accessMedium: 'wifi',
        ssid: 'Soha-Staff',
        authentication: 'radius_802_1x', // gitleaks:allow -- public protocol enum
        accessProfile: 'full',
        policyVersion: 8,
        accessNetworkId: 'access-1',
        networkName: 'Staff Wi-Fi',
        recommendationPriority: 3,
        autoConnect: true,
        nasSession: { state: 'observed', lastReceivedAt: '2026-11-22T00:00:00Z' },
      }],
      bootstrapNetworks: [{
        accessNetworkId: 'guest-1',
        siteId: 'site-1',
        name: 'Visitor',
        ssid: 'Soha-Guest',
        priority: 1,
        autoConnect: false,
      }],
    }
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse(payload))
      .mockResolvedValueOnce(jsonResponse({
        ...payload,
        items: [{ ...payload.items[0], nasSession: { state: 'forged-state' } }],
      }))
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('device-access')

    const result = await getNetworkAdmissionChoices('endpoint-mac-1')
    expect(result.items[0].accessNetworkId).toBe('access-1')
    expect(result.items[0].nasSession).toEqual(payload.items[0].nasSession)
    expect(result.bootstrapNetworks).toHaveLength(1)
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/network-access/connection-options?deviceId=endpoint-mac-1&includeBootstrap=true&includeNasSession=true')
    await expect(getNetworkAdmissionChoices('endpoint-mac-1')).rejects.toBeInstanceOf(ApiError)
  })

  it('keeps password login JSON in the standard HTTP request body', async () => {
    vi.stubGlobal('location', new URL('http://127.0.0.1:9245'))
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({
      data: {
        user: principal,
        tokens: {
          accessToken: 'password-access',
          refreshToken: 'http-only-refresh',
          tokenType: 'Bearer',
          expiresIn: 300,
          expiresAt: '2026-08-20T00:00:00Z',
        },
      },
    }))
    vi.stubGlobal('fetch', fetchMock)

    await loginWithPassword('opensoha', 'secret-password')

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(init.body).toBe('{"login":"opensoha","password":"secret-password"}')
    expect(new Headers(init.headers).get(wailsRequestBodyHeader)).toBeNull()
  })

  it('uses one refresh for concurrent 401 responses and retries each request once', async () => {
    const listener = vi.fn()
    setSessionListener(listener)
    let refreshCalls = 0
    let resolveRefresh: ((response: Response) => void) | undefined
    const authorizations: string[] = []
    const fetchMock = vi.fn((input: string | URL | Request, init?: RequestInit) => {
      const path = String(input)
      const headers = new Headers(init?.headers)
      if (path.endsWith('/auth/refresh')) {
        refreshCalls += 1
        return new Promise<Response>((resolve) => {
          resolveRefresh = resolve
        })
      }
      if (path.endsWith('/auth/bootstrap')) {
        const authorization = headers.get('Authorization') || ''
        authorizations.push(authorization)
        if (authorization === 'Bearer old-token') {
          return Promise.resolve(jsonResponse({ error: { code: 'unauthorized', message: 'Unauthorized' } }, 401))
        }
        return Promise.resolve(jsonResponse({
          data: {
            user: principal,
            currentUser: principal,
            permissionSnapshot: { permissionKeys: [] },
            branding: {},
          },
        }))
      }
      throw new Error(`unexpected request: ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('old-token')

    const first = getBootstrap()
    const second = getBootstrap()
    await vi.waitFor(() => expect(refreshCalls).toBe(1))
    resolveRefresh?.(jsonResponse({
      data: {
        user: principal,
        tokens: {
          accessToken: 'new-token',
          refreshToken: 'must-not-escape',
          tokenType: 'Bearer',
          expiresIn: 300,
          expiresAt: '2026-08-20T00:00:00Z',
        },
      },
    }))

    await Promise.all([first, second])
    expect(refreshCalls).toBe(1)
    expect(listener).toHaveBeenCalledWith(
      { accessToken: 'new-token', user: { ...principal, permissionKeys: [] } },
      { user: { ...principal, permissionKeys: [] }, currentUser: { ...principal, permissionKeys: [] }, permissionSnapshot: { permissionKeys: [] }, branding: {} },
    )
    expect(authorizations).toEqual([
      'Bearer old-token',
      'Bearer old-token',
      'Bearer new-token',
      'Bearer new-token',
      'Bearer new-token',
    ])
  })

  it.each([200, 401])('refreshes an expired access token before retrying logout once (%i)', async (logoutStatus) => {
    const logoutAuthorizations: string[] = []
    let refreshCalls = 0
    let bootstrapCalls = 0
    const fetchMock = vi.fn((input: string | URL | Request, init?: RequestInit) => {
      const path = String(input)
      const authorization = new Headers(init?.headers).get('Authorization')
      if (path.endsWith('/auth/logout')) {
        logoutAuthorizations.push(authorization || '')
        expect(decodedRequestBody(init!)).toBe('{}')
        expect(init?.method).toBe('POST')
        expect(init?.credentials).toBe('include')
        const status = authorization === 'Bearer expired-token' ? 401 : logoutStatus
        return Promise.resolve(jsonResponse(status === 200 ? { status: 'ok' } : { error: { code: 'unauthorized', message: 'Expired' } }, status))
      }
      if (path.endsWith('/auth/refresh')) {
        refreshCalls++
        expect(authorization).toBeNull()
        return Promise.resolve(jsonResponse({ data: { user: principal, tokens: { accessToken: 'renewed-token' } } }))
      }
      if (path.endsWith('/auth/bootstrap')) {
        bootstrapCalls++
        expect(authorization).toBe('Bearer renewed-token')
        return Promise.resolve(jsonResponse({ data: {
          user: principal, currentUser: principal, permissionSnapshot: { permissionKeys: [] }, branding: {},
        } }))
      }
      throw new Error(`unexpected request: ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('expired-token')

    if (logoutStatus === 200) await expect(logoutServer()).resolves.toBeUndefined()
    else await expect(logoutServer()).rejects.toMatchObject({ status: 401 })

    expect(logoutAuthorizations).toEqual(['Bearer expired-token', 'Bearer renewed-token'])
    expect(refreshCalls).toBe(1)
    expect(bootstrapCalls).toBe(1)
    expect(fetchMock).toHaveBeenCalledTimes(4)
  })

  it.each([401, 403, 503, 'mismatched-user'] as const)('rejects a refreshed authority snapshot (%s) without a refresh loop or stale session', async (failure) => {
    const listener = vi.fn()
    setSessionListener(listener)
    setAccessToken('expired-token')
    let refreshCalls = 0
    let bootstrapCalls = 0
    vi.stubGlobal('fetch', vi.fn((input: string | URL | Request) => {
      const path = String(input)
      if (path.endsWith('/auth/refresh')) {
        refreshCalls++
        return Promise.resolve(jsonResponse({ data: { user: principal, tokens: { accessToken: 'renewed-token' } } }))
      }
      if (path.endsWith('/auth/bootstrap')) {
        bootstrapCalls++
        if (bootstrapCalls === 1) return Promise.resolve(jsonResponse({ error: { code: 'unauthorized' } }, 401))
        if (failure === 'mismatched-user') return Promise.resolve(jsonResponse({ data: { user: principal, currentUser: { ...principal, userId: 'other-user' } } }))
        return Promise.resolve(jsonResponse({ error: { code: 'snapshot_unavailable' } }, failure))
      }
      throw new Error(`unexpected request: ${path}`)
    }))
    await expect(getBootstrap()).rejects.toBeInstanceOf(ApiError)
    expect(refreshCalls).toBe(1)
    expect(bootstrapCalls).toBe(2)
    expect(listener).toHaveBeenCalledExactlyOnceWith(null)
  })

  it('discards a refreshed authority snapshot after the service changes', async () => {
    const listener = vi.fn()
    setSessionListener(listener)
    setAccessToken('expired-token')
    let complete!: (response: Response) => void
    let bootstrapCalls = 0
    vi.stubGlobal('fetch', vi.fn((input: string | URL | Request) => {
      const path = String(input)
      if (path.endsWith('/auth/refresh')) return Promise.resolve(jsonResponse({ data: { user: principal, tokens: { accessToken: 'renewed-token' } } }))
      if (path.endsWith('/auth/bootstrap') && ++bootstrapCalls === 1) return Promise.resolve(jsonResponse({ error: { code: 'unauthorized' } }, 401))
      return new Promise<Response>((resolve) => { complete = resolve })
    }))
    const result = expect(getBootstrap()).rejects.toMatchObject({ code: 'session_changed' })
    await vi.waitFor(() => expect(complete).toBeDefined())
    setAccessToken(null)
    setAccessToken('new-service-token')
    complete(jsonResponse({ data: { user: principal, currentUser: principal } }))
    await result
    expect(listener).not.toHaveBeenCalled()
  })

  it.each([401, 403])('clears the session after refresh status %i without retrying in a loop', async (refreshStatus) => {
    const listener = vi.fn()
    setSessionListener(listener)
    setAccessToken('expired-token')
    let bootstrapCalls = 0
    let refreshCalls = 0
    vi.stubGlobal('fetch', vi.fn((input: string | URL | Request) => {
      const path = String(input)
      if (path.endsWith('/auth/bootstrap')) {
        bootstrapCalls += 1
        return Promise.resolve(jsonResponse({ error: { code: 'unauthorized', message: 'Unauthorized' } }, 401))
      }
      if (path.endsWith('/auth/refresh')) {
        refreshCalls += 1
        return Promise.resolve(jsonResponse({ error: { code: 'refresh_expired', message: 'Expired' } }, refreshStatus))
      }
      throw new Error(`unexpected request: ${path}`)
    }))

    await expect(getBootstrap()).rejects.toMatchObject({ status: 401, code: 'unauthorized' })

    expect(bootstrapCalls).toBe(1)
    expect(refreshCalls).toBe(1)
    expect(listener).toHaveBeenCalledOnce()
    expect(listener).toHaveBeenCalledWith(null)
  })

  it('keeps the access token when refresh fails because the Server is unreachable', async () => {
    const listener = vi.fn()
    const authorizations: string[] = []
    let bootstrapCalls = 0
    setSessionListener(listener)
    setAccessToken('offline-token')
    vi.stubGlobal('fetch', vi.fn((input: string | URL | Request, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/refresh')) return Promise.reject(new Error('offline'))
      if (path.endsWith('/auth/bootstrap')) {
        bootstrapCalls += 1
        authorizations.push(new Headers(init?.headers).get('Authorization') || '')
        if (bootstrapCalls === 1) {
          return Promise.resolve(jsonResponse({ error: { code: 'unauthorized', message: 'Unauthorized' } }, 401))
        }
        return Promise.resolve(jsonResponse({
          data: {
            user: principal,
            currentUser: principal,
            permissionSnapshot: { permissionKeys: [] },
            branding: {},
          },
        }))
      }
      throw new Error(`unexpected request: ${path}`)
    }))

    await expect(getBootstrap()).rejects.toMatchObject({ status: 0, code: 'network_error' })
    await expect(getBootstrap()).resolves.toMatchObject({ user: principal })

    expect(listener).not.toHaveBeenCalled()
    expect(authorizations).toEqual(['Bearer offline-token', 'Bearer offline-token'])
  })

  it('preserves the response request ID on API errors', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(
      { error: { code: 'upstream_unavailable', message: 'Try again later' } },
      503,
      { 'X-Request-ID': 'request-503' },
    )))

    await expect(getBootstrap()).rejects.toMatchObject({
      status: 503,
      code: 'upstream_unavailable',
      requestId: 'request-503',
    })
  })

  it('preserves the response request ID on host errors', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(
      { error: { code: 'configuration_unavailable', message: 'Configuration is unavailable' } },
      503,
      { 'X-Request-ID': 'host-request-503' },
    )))

    await expect(getHostState()).rejects.toMatchObject({
      status: 503,
      code: 'configuration_unavailable',
      requestId: 'host-request-503',
    })
  })

  it('uses direct host contracts for network status and actions', async () => {
    const disconnected = {
      state: 'disconnected' as const,
      runtimeId: 'endpoint-1',
      deviceId: 'device-1',
      configurationVersion: 0,
      policyVersion: 0,
      uptimeSeconds: 10,
    }
    const connected = {
      ...disconnected,
      state: 'connected' as const,
      siteId: 'site-1',
      networkSpaceId: 'space-1',
      sessionId: 'session-1',
    }
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(disconnected))
      .mockResolvedValueOnce(jsonResponse(connected))
      .mockResolvedValueOnce(jsonResponse(disconnected))
    vi.stubGlobal('fetch', fetchMock)

    await expect(getNetworkStatus()).resolves.toEqual(disconnected)
		await expect(connectNetwork({ siteId: 'site-1', networkSpaceId: 'space-1', gatewayId: 'gateway-b', mode: 'internal_ztna', resourceIds: ['resource-db'], accessGrantId: 'grant-1', accessGrantToken: 'grant-token' })).resolves.toEqual(connected)
    await expect(disconnectNetwork()).resolves.toEqual(disconnected)

    expect(fetchMock.mock.calls[0]?.[0]).toBe('/app/v1/network/status')
    expect(fetchMock.mock.calls[1]?.[0]).toBe('/app/v1/network/connect')
    expect(decodedRequestBody(fetchMock.mock.calls[1]?.[1] as RequestInit))
			.toBe('{"siteId":"site-1","networkSpaceId":"space-1","gatewayId":"gateway-b","mode":"internal_ztna","resourceIds":["resource-db"],"accessGrantId":"grant-1","accessGrantToken":"grant-token"}')
    expect(fetchMock.mock.calls[2]?.[0]).toBe('/app/v1/network/disconnect')
    expect(decodedRequestBody(fetchMock.mock.calls[2]?.[1] as RequestInit)).toBe('{}')
  })

  it('creates a short-lived network access grant through the authenticated management API', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({
      data: {
        grant: {
          id: 'grant-1',
          subjectId: 'user-1',
          deviceId: 'device-1',
          siteId: 'site-1',
          networkSpaceId: 'space-1',
          mode: 'internal_ztna',
          resourceIds: ['resource-db'],
          policyVersion: 7,
          status: 'issued',
          createdBy: 'user-1',
          createdAt: '2026-09-03T00:00:00Z',
          expiresAt: '2026-09-03T00:05:00Z',
        },
        token: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      },
    }))
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('access-token')

    await expect(createNetworkAccessGrant({
      deviceId: 'device-1',
      siteId: 'site-1',
      networkSpaceId: 'space-1',
      mode: 'internal_ztna',
      resourceIds: ['resource-db'],
      ttlSeconds: 300,
    })).resolves.toMatchObject({ token: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', grant: { id: 'grant-1' } })

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(path).toBe('/api/v1/network-access/access-grants')
    expect(new Headers(init.headers).get('Authorization')).toBe('Bearer access-token')
    expect(decodedRequestBody(init)).toBe('{"deviceId":"device-1","siteId":"site-1","networkSpaceId":"space-1","mode":"internal_ztna","resourceIds":["resource-db"],"ttlSeconds":300}')
  })

  it('uses the authenticated profile, password, and logout contracts', async () => {
    const profile = {
      userId: 'user-1',
      username: 'admin',
      displayName: 'Soha Admin',
      email: 'admin@soha.local',
      phone: '13800138000',
      avatarUrl: 'https://soha.local/avatar.png',
      avatarFit: 'cover',
      status: 'active',
      roles: ['admin'],
      teams: [],
      projects: [],
      tags: [],
      identities: [],
    }
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse({ data: profile }))
      .mockResolvedValueOnce(jsonResponse({ data: { message: 'password changed' } }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('profile-token')

    await expect(updateProfile({
      displayName: profile.displayName,
      email: profile.email,
      phone: profile.phone,
      avatarUrl: profile.avatarUrl,
      avatarFit: profile.avatarFit,
    })).resolves.toEqual(profile)
    await expect(changePassword('old-password', 'new-password')).resolves.toBeUndefined()
    await expect(logoutServer()).resolves.toBeUndefined()

    const [profilePath, profileInit] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(profilePath).toBe('/api/v1/auth/profile')
    expect(profileInit).toMatchObject({
      method: 'PATCH',
      credentials: 'include',
    })
    expect(decodedRequestBody(profileInit)).toBe(JSON.stringify({
      displayName: profile.displayName,
      email: profile.email,
      phone: profile.phone,
      avatarUrl: profile.avatarUrl,
      avatarFit: profile.avatarFit,
    }))

    const [passwordPath, passwordInit] = fetchMock.mock.calls[1] as [string, RequestInit]
    expect(passwordPath).toBe('/api/v1/auth/profile/password')
    expect(passwordInit).toMatchObject({
      method: 'POST',
      credentials: 'include',
    })
    expect(decodedRequestBody(passwordInit)).toBe(JSON.stringify({
      currentPassword: 'old-password',
      newPassword: 'new-password',
    }))

    const [logoutPath, logoutInit] = fetchMock.mock.calls[2] as [string, RequestInit]
    expect(logoutPath).toBe('/api/v1/auth/logout')
    expect(logoutInit).toMatchObject({ method: 'POST', credentials: 'include' })
    expect(decodedRequestBody(logoutInit)).toBe('{}')

    for (const init of [profileInit, passwordInit, logoutInit]) {
      expect(new Headers(init.headers).get('Authorization')).toBe('Bearer profile-token')
    }
  })

  it('reads, checks, and explicitly installs desktop updates through separate runtime endpoints', async () => {
    const status = {
      supported: true,
      installMode: 'self' as const,
      state: 'available',
      currentVersion: '0.2.0',
      availableVersion: '0.2.1',
      downloadMode: 'delta' as const,
    }
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(jsonResponse(status)))
    vi.stubGlobal('fetch', fetchMock)

    await expect(getUpdateStatus()).resolves.toEqual(status)
    await expect(checkForUpdates()).resolves.toEqual(status)
    await expect(installUpdate()).resolves.toEqual(status)

    expect(fetchMock).toHaveBeenCalledTimes(3)
    expect(fetchMock).toHaveBeenNthCalledWith(1, '/app/v1/updates/status', expect.objectContaining({
      credentials: 'include',
    }))
    expect(fetchMock).toHaveBeenNthCalledWith(2, '/app/v1/updates/check', expect.objectContaining({
      credentials: 'include',
      method: 'POST',
    }))
    expect(fetchMock).toHaveBeenNthCalledWith(3, '/app/v1/updates/install', expect.objectContaining({
      credentials: 'include',
      method: 'POST',
    }))
    for (const call of fetchMock.mock.calls.slice(1)) {
      const [, init] = call as [string, RequestInit]
      expect(decodedRequestBody(init)).toBe('{}')
    }
  })

  it('preserves runtime update errors and request IDs', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(
      { error: { code: 'updates_unavailable', message: '当前构建未配置更新源' } },
      503,
      { 'X-Request-ID': 'update-request-503' },
    )))

    await expect(checkForUpdates()).rejects.toMatchObject({
      status: 503,
      code: 'updates_unavailable',
      message: '当前构建未配置更新源',
      requestId: 'update-request-503',
    })
  })

  it('uses the native software endpoints without exposing raw artifact metadata', async () => {
    const software = {
      id: 'package/desktop agent',
      name: 'Soha Agent',
      publisher: 'OpenSoha',
      version: '1.2.3',
      size: 12_345,
    }
    const queued = {
      id: 'task/1',
      softwareId: software.id,
      name: software.name,
      state: 'queued' as const,
      progress: 0,
      message: '等待下载',
    }
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse({ items: [software] }))
      .mockResolvedValueOnce(jsonResponse({ task: queued }, 202))
      .mockResolvedValueOnce(jsonResponse({ task: { ...queued, state: 'completed', progress: 100 } }))
    vi.stubGlobal('fetch', fetchMock)

    const listed = await listSoftware('access-token')
    expect(listed).toEqual({ items: [software] })
    expect(listed.items[0]).not.toHaveProperty('sha256')
    await expect(installSoftware(software.id, 'access-token')).resolves.toEqual({ task: queued })
    await expect(getSoftwareTask(queued.id)).resolves.toMatchObject({ task: { state: 'completed' } })

    const [listPath, listInit] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(listPath).toBe('/app/v1/software')
    expect(new Headers(listInit.headers).get('Authorization')).toBe('Bearer access-token')

    const [installPath, installInit] = fetchMock.mock.calls[1] as [string, RequestInit]
    expect(installPath).toBe('/app/v1/software/package%2Fdesktop%20agent/install')
    expect(installInit.method).toBe('POST')
    expect(new Headers(installInit.headers).get('Authorization')).toBe('Bearer access-token')

    const [taskPath, taskInit] = fetchMock.mock.calls[2] as [string, RequestInit]
    expect(taskPath).toBe('/app/v1/software/tasks/task%2F1')
    expect(new Headers(taskInit.headers).get('Authorization')).toBeNull()
  })

  it('starts desktop provider login through the host and keeps only the access token', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({
      data: {
        user: principal,
        tokens: {
          accessToken: 'desktop-access',
          refreshToken: 'http-only-refresh',
          tokenType: 'Bearer',
          expiresIn: 300,
          expiresAt: '2026-08-20T00:00:00Z',
        },
      },
    }))
    vi.stubGlobal('fetch', fetchMock)
    const controller = new AbortController()

    const session = await loginWithProvider('oidc-main', controller.signal)

    expect(session).toEqual({ accessToken: 'desktop-access', user: { ...principal, permissionKeys: [] } })
    expect(fetchMock).toHaveBeenCalledOnce()
    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(path).toBe('/app/v1/auth/desktop/start')
    expect(JSON.parse(decodedRequestBody(init))).toEqual({ providerId: 'oidc-main' })
    expect(init.signal).toBe(controller.signal)
  })

  it('uses generated portal envelopes, encoded IDs, and the current App bearer', async () => {
    const application = {
      id: 'app/1',
      slug: 'console',
      name: 'Soha Console',
      status: 'enabled',
      createdAt: '2026-08-31T01:00:00Z',
      updatedAt: '2026-08-31T01:00:00Z',
    }
    const bootstrap = {
      principal,
      applications: [application],
      favorites: [],
      recent: [],
      categories: ['console'],
      security: {
        principal,
        mfaEnabled: false,
        linkedSources: [],
        activeSession: 1,
      },
    }
    const fetchMock = vi.fn((input: string | URL | Request, init?: RequestInit) => {
      const path = String(input)
      const method = init?.method || 'GET'
      expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer portal-token')
      if (path.endsWith('/portal/bootstrap')) return Promise.resolve(jsonResponse({ data: bootstrap }))
      if (path.endsWith('/portal/applications/app%2F1') && method === 'GET') {
        return Promise.resolve(jsonResponse({ data: application }))
      }
      if (path.endsWith('/portal/applications/app%2F1/launch')) {
        expect(JSON.parse(decodedRequestBody(init!))).toEqual({ surface: 'desktop' })
        return Promise.resolve(jsonResponse({
          data: {
            application,
            launchUrl: '/auth/browser-handoff/handoff-1',
            providerType: 'link',
            decision: 'allow',
            handoffExpiresAt: '2026-08-31T01:01:00Z',
          },
        }))
      }
      if (path.endsWith('/portal/applications/app%2F1/favorite') && method === 'POST') {
        return Promise.resolve(jsonResponse({ data: { ...application, favorite: true } }))
      }
      if (path.endsWith('/portal/applications/app%2F1/favorite') && method === 'DELETE') {
        return Promise.resolve(new Response(null, { status: 204 }))
      }
      throw new Error(`unexpected request: ${method} ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('portal-token')

    await expect(getPortalBootstrap()).resolves.toEqual(bootstrap)
    await expect(getPortalApplication('app/1')).resolves.toEqual(application)
    await expect(launchPortalApplication('app/1')).resolves.toMatchObject({
      launchUrl: '/auth/browser-handoff/handoff-1',
      handoffExpiresAt: '2026-08-31T01:01:00Z',
    })
    await expect(setPortalFavorite('app/1', true)).resolves.toMatchObject({ favorite: true })
    await expect(setPortalFavorite('app/1', false)).resolves.toBeUndefined()
  })

  it('opens external navigation only through the App host action', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ data: { status: 'ok' } }))
    vi.stubGlobal('fetch', fetchMock)

    await openBrowserURL('https://soha.example.com/auth/browser-handoff/handoff-1')

    expect(fetchMock).toHaveBeenCalledWith(
      '/app/v1/browser/open',
      expect.objectContaining({ method: 'POST' }),
    )
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(JSON.parse(decodedRequestBody(init))).toEqual({
      url: 'https://soha.example.com/auth/browser-handoff/handoff-1',
    })
  })

  it('queries and strictly validates app-hosting portal catalog, audience candidates, owned apps, and workspace deployments', async () => {
    const author = {
      userId: 'user-author',
      displayName: '张伟',
      avatarUrl: 'https://soha.example.com/avatar/zhangwei.png',
      teamNames: ['市场部'],
    }
    const hostedApp = {
      id: 'hosted-1',
      name: '排班小工具',
      description: '运营组排班面板',
      kind: 'static' as const,
      dnsLabel: 'schedule-a1b2',
      host: 'schedule-a1b2.apps.example.com',
      url: 'https://schedule-a1b2.apps.example.com/',
      spaFallback: true,
      ownerUserId: 'user-author',
      ownerProfile: author,
      maintainerUserIds: [],
      visibility: { mode: 'selected' as const, teamIds: ['team-ops'], userIds: ['user-2'] },
      status: 'online' as const,
      activeRevisionId: 'rev-1',
      activeRevisionNumber: 1,
      totalBytes: 2048,
      routeGeneration: 3,
      createdAt: '2026-11-21T01:00:00Z',
      updatedAt: '2026-11-21T01:05:00Z',
    }
    const revision = {
      id: 'rev-1',
      appId: 'hosted-1',
      revisionNumber: 1,
      kind: 'static' as const,
      status: 'ready' as const,
      bundleSha256: 'a'.repeat(64),
      fileCount: 3,
      totalBytes: 2048,
      spaFallback: true,
      createdBy: 'user-author',
      createdAt: '2026-11-21T01:05:00Z',
    }
    const catalog = {
      items: [
        {
          id: hostedApp.id,
          name: hostedApp.name,
          description: hostedApp.description,
          kind: hostedApp.kind,
          dnsLabel: hostedApp.dnsLabel,
          host: hostedApp.host,
          url: hostedApp.url,
          author,
          updatedAt: hostedApp.updatedAt,
        },
      ],
      authors: [{ ...author, visibleAppCount: 2 }],
      myAppsCount: 1,
      total: 1,
    }
    const candidates = {
      users: [{ id: 'user-2', username: 'lisi', displayName: '李四', department: '财务部' }],
      teams: [{ id: 'team-ops', name: '运营部', slug: 'ops' }],
    }

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ data: catalog }))
      .mockResolvedValueOnce(jsonResponse({ data: candidates }))
      .mockResolvedValueOnce(jsonResponse({ data: { items: [hostedApp], total: 1 } }))
      .mockResolvedValueOnce(jsonResponse({ data: { app: hostedApp, revision, created: true } }, 201))
      .mockResolvedValueOnce(jsonResponse({ data: { app: hostedApp, revision: { ...revision, appId: 'other-app' }, created: true } }))
    vi.stubGlobal('fetch', fetchMock)
    setAccessToken('hosting-token')

    await expect(
      getPortalColleagueApps({ query: ' 张伟 ', kind: 'static', authorUserId: 'user-author', limit: 24, offset: 0 }),
    ).resolves.toEqual(catalog)
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      '/api/v1/app-hosting/portal/apps?query=%E5%BC%A0%E4%BC%9F&kind=static&authorUserId=user-author&limit=24&offset=0',
    )

    await expect(searchAppHostingAudience(' 财务 ', 20)).resolves.toEqual(candidates)
    expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/v1/app-hosting/audience-candidates?query=%E8%B4%A2%E5%8A%A1&limit=20')

    await expect(listMyHostedApps()).resolves.toEqual([hostedApp])
    expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/v1/app-hosting/apps?scope=mine&limit=100')

    const deployPayload = {
      name: '排班小工具',
      spaFallback: true,
      visibility: { mode: 'selected' as const, teamIds: ['team-ops'], userIds: ['user-2'] },
      source: {
        kind: 'personal_environment' as const,
        sourcePath: 'dist',
        assistantId: 'assistant-1',
        environmentVersion: 4,
      },
      idempotencyKey: 'idem-123',
    }
    await expect(deployWorkspaceHostedApp(deployPayload)).resolves.toEqual({
      app: hostedApp,
      revision,
      created: true,
    })
    expect(fetchMock.mock.calls[3]?.[0]).toBe('/api/v1/app-hosting/workspace-deployments')
    expect(JSON.parse(decodedRequestBody(fetchMock.mock.calls[3]?.[1] as RequestInit))).toEqual(deployPayload)

    // Rejects mismatched revision.appId receipt
    await expect(deployWorkspaceHostedApp(deployPayload)).rejects.toMatchObject({
      code: 'response_contract_mismatch',
    })
  })

  it('validates external hosted app URLs and Web my-apps URLs against scheme and credential injection', () => {
    expect(
      validateExternalHostedAppURL('https://schedule-a1b2.apps.example.com/board?tab=1', 'https://soha.example.com'),
    ).toBe('https://schedule-a1b2.apps.example.com/board?tab=1')

    expect(
      validateExternalHostedAppURL('http://schedule-a1b2.apps.localhost:8080/', 'http://127.0.0.1:8080'),
    ).toBe('http://schedule-a1b2.apps.localhost:8080/')

    expect(() =>
      validateExternalHostedAppURL('http://schedule-a1b2.apps.example.com/', 'https://soha.example.com'),
    ).toThrow()
    expect(() =>
      validateExternalHostedAppURL('http://schedule-a1b2.apps.example.com/', 'http://remote.example.com'),
    ).toThrow()
    expect(() => validateExternalHostedAppURL('javascript:alert(1)', 'https://soha.example.com')).toThrow()
    expect(() => validateExternalHostedAppURL('file:///etc/passwd', 'https://soha.example.com')).toThrow()
    expect(() =>
      validateExternalHostedAppURL('https://user:secret@schedule.apps.example.com/', 'https://soha.example.com'),
    ).toThrow()
    expect(() => validateExternalHostedAppURL('/relative/path', 'https://soha.example.com')).toThrow()

    expect(buildWebMyAppsURL('https://soha.example.com')).toBe('https://soha.example.com/portal/my-apps')
    expect(buildWebMyAppsURL('http://localhost:8080')).toBe('http://localhost:8080/portal/my-apps')
    expect(() => buildWebMyAppsURL('javascript:alert(1)')).toThrow()
    expect(() => buildWebMyAppsURL('https://admin:pass@soha.example.com')).toThrow()
    expect(() => buildWebMyAppsURL('http://soha.example.com')).toThrow()

    expect(buildWebSpaceURL('https://soha.example.com')).toBe('https://soha.example.com/space/office')
    expect(buildWebSpaceURL('http://127.0.0.1:8080')).toBe('http://127.0.0.1:8080/space/office')
    expect(() => buildWebSpaceURL('javascript:alert(1)')).toThrow()
    expect(() => buildWebSpaceURL('http://soha.example.com')).toThrow()

    expect(buildWebPortalPathURL('https://soha.example.com', '/delivery/releases/rel-1')).toBe(
      'https://soha.example.com/delivery/releases/rel-1',
    )
    expect(buildWebPortalPathURL('https://soha.example.com')).toBe(
      'https://soha.example.com/portal/inbox',
    )
    expect(() => buildWebPortalPathURL('https://soha.example.com', '//evil.example.com/x')).toThrow()
    expect(() => buildWebPortalPathURL('https://soha.example.com', 'https://evil.example.com')).toThrow()
  })

  it('lists and decides portal inbox items with strict contract checks', async () => {
    setAccessToken('access-token')
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({
          data: {
            items: [
              {
                id: 'inbox-1',
                sourceId: 'rel-1',
                category: 'delivery',
                subKind: 'delivery_plan',
                title: '生产发布审批',
                summary: '允许 payments-api v2.1 发布至 prod',
                status: 'pending',
                priority: 'high',
                canApprove: true,
                canReject: true,
                requiresReasonOnReject: true,
                targetPath: '/delivery/releases/rel-1',
                createdAt: '2026-12-04T08:00:00Z',
                requesterName: 'Alice',
                expectedDigest: 'sha256:abc',
              },
            ],
            counts: {
              totalActionable: 1,
              submittedPending: 0,
              delivery: 1,
              appHosting: 0,
              networkAccess: 0,
              heya: 0,
              aiGateway: 0,
            },
            degradedSources: [],
          },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          data: {
            id: 'inbox-1',
            category: 'delivery',
            decision: 'approve',
            status: 'approved',
            decidedAt: '2026-12-04T08:05:00Z',
          },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          data: {
            items: [{ id: 'bad-item' }],
            counts: { totalActionable: -1 },
            degradedSources: [],
          },
        }),
      )
    vi.stubGlobal('fetch', fetchMock)

    const list = await listPortalInboxItems({ view: 'actionable', category: 'delivery', query: 'prod', limit: 20 })
    expect(list.counts.totalActionable).toBe(1)
    expect(list.items[0].id).toBe('inbox-1')
    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/v1/portal/inbox?category=delivery&view=actionable&query=prod&limit=20',
    )

    const decision = await decidePortalInboxItem('inbox-1', {
      decision: 'approve',
      expectedDigest: 'sha256:abc',
    })
    expect(decision.status).toBe('approved')
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/portal/inbox/inbox-1/decide')
    expect(JSON.parse(decodedRequestBody(fetchMock.mock.calls[1][1] as RequestInit))).toEqual({
      decision: 'approve',
      expectedDigest: 'sha256:abc',
    })

    await expect(listPortalInboxItems()).rejects.toMatchObject({
      code: 'response_contract_mismatch',
    })
  })
})

function decodedRequestBody(init: RequestInit): string {
  expect(init.body).toBeUndefined()
  const encodedBody = new Headers(init.headers).get(wailsRequestBodyHeader)
  expect(encodedBody).not.toBeNull()
  return decodeURIComponent(encodedBody!)
}

function jsonResponse(payload: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}
