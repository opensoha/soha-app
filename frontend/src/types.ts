import type { EndpointChannelReceipt } from '@opensoha/contracts/gen/ts/sohaapi'
import type {
  AuthProvider as ContractAuthProvider,
  IdentityApplication as ContractIdentityApplication,
  LoginOptions as ContractLoginOptions,
  Principal as ContractPrincipal,
} from '@opensoha/contracts/gen/ts/sohaapi'

export type AuthProvider = ContractAuthProvider
export type LoginOptions = ContractLoginOptions
export type Principal = ContractPrincipal

// ponytail: remove this compatibility layer when @opensoha/contracts >= 0.1.16 is published.
type PortalProviderType = 'link' | 'oidc' | 'proxy' | 'saml'

export type IdentityApplication = Omit<ContractIdentityApplication, 'status'> & {
  iconUrl?: string
  category?: string
  tags?: string[]
  providerId?: string
  providerType?: PortalProviderType
  portalVisible?: boolean
  featured?: boolean
  sortOrder?: number
  status: 'active' | 'draft' | 'enabled' | 'disabled' | 'maintenance'
  metadata?: Record<string, unknown>
  favorite?: boolean
  lastLaunchedAt?: string
  createdBy?: string
  updatedBy?: string
}

export interface IdentityApplicationLaunch {
  id: string
  applicationId: string
  applicationName?: string
  userId: string
  providerId?: string
  providerType: PortalProviderType
  result: string
  reason?: string
  launchUrl?: string
  sourceIp?: string
  userAgent?: string
  createdAt: string
}

export interface PortalBootstrap {
  principal: Principal
  applications: IdentityApplication[]
  favorites: IdentityApplication[]
  recent: IdentityApplicationLaunch[]
  categories: string[]
  security: {
    principal: Principal
    mfaEnabled: boolean
    linkedSources: string[]
    activeSession: number
    recentLoginAt?: string
  }
}

export interface PortalLaunchDecision {
  application: IdentityApplication
  launchUrl: string
  providerType: PortalProviderType
  decision: 'allow'
  handoffExpiresAt?: string
}

export interface Session {
  accessToken: string
  user: Principal
}

export interface Branding {
  appTitle?: string
  sidebarTitle?: string
  slogan?: string
  loginLogoUrl?: string
  expandedLogoUrl?: string
  collapsedLogoUrl?: string
  faviconUrl?: string
}

export interface PermissionSnapshot {
  permissionKeys: string[]
}

export interface Bootstrap {
  user: Principal
  currentUser: Principal
  permissionSnapshot: PermissionSnapshot
  branding: Branding
}

export interface LinkedIdentity {
  id?: string
  providerType: string
  providerId?: string
  displayName?: string
  email?: string
  lastLoginAt?: string
}

export interface UserProfile {
  userId: string
  username: string
  displayName: string
  email: string
  phone?: string
  avatarUrl?: string
  avatarFit?: string
  status: string
  roles: string[]
  teams: string[]
  projects: string[]
  tags: string[]
  identities: LinkedIdentity[]
  lastLoginAt?: string
}

export interface ProfileUpdate {
  displayName: string
  email: string
  phone?: string
  avatarUrl?: string
  avatarFit?: string
}

export interface Announcement {
  id: string
  title: string
  summary: string
  level: string
  publishedAt?: string | null
  isRead: boolean
}

export interface AnnouncementInbox {
  items: Announcement[]
  unreadCount: number
}

export type ConnectionStatus =
  | 'unconfigured'
  | 'checking'
  | 'online'
  | 'not_ready'
  | 'offline'
  | 'tls_error'
  | 'incompatible'

export interface ConnectionCheck {
  status: ConnectionStatus
  serverUrl: string
  code?: string
}

export type EndpointDeviceType = 'desktop' | 'laptop' | 'server' | 'mobile' | 'tablet' | 'virtual' | 'unknown'

export interface EndpointNetworkInterface {
  name: string
  displayName?: string
  kind: 'physical' | 'virtual' | 'loopback' | 'unknown'
  status: 'up' | 'down' | 'unknown'
  macAddress?: string
  ipv4Addresses: string[]
  ipv6Addresses: string[]
  dnsServers?: string[]
}

export interface EndpointDeviceReportedFacts {
  osName?: string
  osVersion?: string
  osBuild?: string
  architecture: string
  manufacturer?: string
  model?: string
  serialNumber?: string
  agentVersion: string
  collectedAt: string
  networkInterfaces: EndpointNetworkInterface[]
}

export interface EndpointDeviceRegistrationInput {
  name: string
  hostname?: string
  platform: string
  deviceType?: EndpointDeviceType
  reportedFacts?: EndpointDeviceReportedFacts
}

export interface AppInfo {
  name: string
  version: string
  platform: string
  arch: string
  deviceId?: string
  hostname?: string
  deviceType?: EndpointDeviceType
  reportedFacts?: EndpointDeviceReportedFacts
  logDirectory: string
  updateSupported: boolean
  updateState?: string
}

export interface HostState {
  serverUrl: string
  configurationSource:
    | 'default'
    | 'saved'
    | 'environment'
    | 'runtime'
    | 'preset'
    | 'hosted'
  managedByEnvironment: boolean
  hostedAllocation?: {
    status: 'resolved' | 'unassigned' | 'failed' | 'unavailable' | 'disabled'
    code?: string
    retryable?: boolean
    alias?: string
  }
  app: AppInfo
}

export type NetworkAccessMode = 'internal_ztna' | 'external_vpn' | 'external_vpn_ztna' | 'external_direct_ztna'
export type NetworkAccessGrantMode = Exclude<NetworkAccessMode, 'external_vpn'>

export interface NetworkAccessGrantInput {
  deviceId: string
  siteId: string
  networkSpaceId: string
  mode: NetworkAccessGrantMode
  resourceIds: string[]
  ttlSeconds?: number
}

export interface NetworkAccessGrantSecret {
  grant: { id: string }
  token: string
}

export type NetworkAccessMedium = 'wifi' | 'wired'

export interface NasSessionObservation {
  state: 'pending' | 'observed' | 'ended' | 'unknown'
  lastReceivedAt?: string
}

export interface NetworkConnectionOption {
  siteId: string
  siteName: string
  accessMedium: NetworkAccessMedium
  ssid?: string
  authentication: 'radius_802_1x' // gitleaks:allow -- public protocol enum
  accessProfile: 'onboarding' | 'full' | 'restricted' | 'quarantine' | 'deny'
  policyVersion: number
  accessNetworkId?: string
  networkName?: string
  recommendationPriority?: number
  autoConnect?: boolean
  nasSession?: NasSessionObservation
  strictOnline?: { leaseUntil?: string }
}

export interface NetworkBootstrapOption {
  accessNetworkId: string
  siteId: string
  name: string
  ssid: string
  priority: number
  autoConnect: boolean
}

export interface NetworkConnectionOptions {
  items: NetworkConnectionOption[]
  bootstrapNetworks: NetworkBootstrapOption[]
}

export interface AdmissionInput {
  profileId: string;
  adapterId?: string;
  password?: string;
}

export type AdmissionAction = "prepare" | "check" | "connect" | "open" | "remove";

export interface AdmissionStatus {
  supported: boolean;
  demo?: { nasSession: 'pending' | 'observed' };
  profiles: {
    id: string;
    siteId: string;
    accessMedium: "wifi" | "wired";
    ssid?: string;
    adapterId?: string;
    state: "available" | "installation_required" | "activation_pending" | "installed" | "drift" | "authorization_expired" | "action_required";
    artifactPath?: string;
    eapMethod?: "tls" | "ttls";
    innerMethod?: "pap";
    supported?: boolean;
    unsupportedReason?: string;
    credentialInteraction?: "system-prompt" | "app-input";
  }[];
  adapters: {
    id: string;
    name: string;
    medium: "wifi" | "wired";
    macAddress: string;
    ethernetPosition?: number;
    enabled: boolean;
    linkUp: boolean;
  }[];
  validUntil?: string;
  certificateUntil?: string;
  diagnostic?: string;
}

export interface NetworkLinkStatus {
  known?: boolean
  connected: boolean
  medium?: NetworkAccessMedium
  openWifiSsid?: string
  interfaceName?: string
  ipAddress?: string
  gateway?: string
  dnsServers: string[]
  demo?: { nasSession: 'pending' | 'observed' }
}

export type NetworkConnectInput = { intentId: string; intentToken: string; requestId: string } | LegacyNetworkConnectInput

export interface LegacyNetworkConnectInput {
	siteId: string
	networkSpaceId: string
	gatewayId?: string
	mode: NetworkAccessMode
  resourceIds: string[]
  accessGrantId?: string
  accessGrantToken?: string
}

export interface NetworkServiceStatus {
  demo?: NetworkLinkStatus['demo']
 channelControls?: { policyVersion: number; policyFresh: boolean; controlReachable: boolean; lastObservedAt: string; channels: EndpointChannelReceipt[]; diagnostic: string }

  presenceState?: 'healthy' | 'unhealthy' | 'unavailable'
  presenceLastReceivedAt?: string
  presenceEpoch?: number
  profileId?: string
  profileRevision?: number
  selection?: 'auto' | 'manual'
  selectionReason?: string
  decisionId?: string
  phase?: string
  probeResults?: { gatewayId: string; sentCount: number; rttSamplesMs: number[] }[]
  probeMeasuredAt?: string
  failoverOnDisconnect?: boolean
  retryCooldownSeconds?: number
  maxAttempts?: number
  connectedAt?: string
  tunnelIP?: string

  state: 'disconnected' | 'connecting' | 'connected' | 'degraded' | 'awaiting_enrollment'
  runtimeId: string
  deviceId: string
  siteId?: string
  networkSpaceId?: string
  mode?: NetworkAccessMode
  resourceIds?: string[]
  sessionId?: string
  gatewayId?: string
  configurationVersion: number
  policyVersion: number
  validUntil?: string
  sessionValidUntil?: string
  mihomoMode?: 'managed_follow' | 'app_subscription'
  mihomoProfileId?: string
  mihomoProfileRevision?: number
  mihomoPolicyVersion?: number
  uptimeSeconds: number
  diagnostic?: string
}

export interface MihomoAppInput {
	subscriptionUrl?: string
	selectedProxy?: string
}

export interface MihomoAppStatus {
	mode: 'app_subscription'
	profileId: string
	profileRevision: number
	configured: boolean
	selectedProxy?: string
	proxies: string[]
}

export interface UpdateStatus {
  supported: boolean
  installMode: 'self' | 'external' | 'disabled'
  state: 'unconfigured' | 'idle' | 'checking' | 'up-to-date' | 'available' | 'downloading' | 'verifying' | 'installing' | 'ready' | 'error'
  currentVersion: string
  availableVersion?: string
  downloadMode?: 'delta' | 'full'
  lastCheckedAt?: string
  releaseURL?: string
  installerFormat?: 'exe' | 'msi'
  errorCode?: string
}

export interface SoftwarePackage {
  id: string
  name: string
  description?: string
  publisher: string
  category?: string
  version: string
  size: number
}

export type SoftwareTaskState =
  | 'queued'
  | 'downloading'
  | 'verifying'
  | 'opening'
  | 'completed'
  | 'failed'

export interface SoftwareInstallTask {
  id: string
  softwareId: string
  name: string
  state: SoftwareTaskState
  progress: number
  message: string
}

export interface SoftwareListResponse {
  items: SoftwarePackage[]
}

export interface SoftwareTaskResponse {
  task: SoftwareInstallTask
}

export function displayName(user: Principal | null | undefined): string {
  if (!user) return ''
  const preferred = user.displayName
  return typeof preferred === 'string' && preferred.trim() ? preferred : user.userName || user.email
}

export function avatarURL(user: Principal | null | undefined): string | undefined {
  const value = user?.avatarUrl
  return typeof value === 'string' && value ? value : undefined
}

// App-private readback from the native proxy owner. No controller secrets.
export interface ProxyRule {
  ruleId: string; source: 'protection' | 'organization_required' | 'personal' | 'organization_default' | 'fallback'; order: number; enabled: boolean;
  matcher: { type: 'domain' | 'domain_suffix' | 'cidr' | 'process_name' | 'process_path' | 'all'; value?: string };
  action: { type: 'reject' | 'direct' | 'node' | 'group'; targetId?: string };
}
export interface ProxyRulesInput { expectedOrgRevision: number; expectedPersonalRevision: number; rules: ProxyRule[] }
export interface ProxyAction { kind: 'start' | 'stop' | 'restart' | 'select' | 'probe' | 'close' | 'refresh_subscription' | 'refresh_status' | 'repair'; groupId?: string; nodeId?: string; probeProfileId?: string; connectionId?: string; processEpoch?: string }
export interface ProxyWorkbench {
 engine: string; mode: string; deliveryMode: string; profileId: string; bundleId: string; revision: number; orgRevision: number; personalRevision: number; state: string; reasonCode?: string;
 process: { ownership: string; state: string; pid?: number; processEpoch: string; desiredRunning: boolean; startedAt?: string };
 capabilities: {name: string; state: string; reasonCode?: string}[];
 nodes: {nodeId: string; label: string}[];
 groups: {groupId: string; label: string; nodeIds: string[]; selectedNodeId?: string; type: string}[];
 rules: {orgRevision: number; personalRevision: number; rules: ProxyRule[]; effectiveRules: ProxyRule[]; conflicts: {ruleId: string; blockingRuleId: string; reasonCode: string}[]}; maskedRules: ProxyRule[];
 traffic: {processEpoch: string; observedAt: string; uploadTotal: number; downloadTotal: number; uploadBytesPerSecond: number | null; downloadBytesPerSecond: number | null; state: string};
 connections: {processEpoch: string; observedAt: string; totalActive: number; returnedCount: number; truncated: boolean; items: {connectionId: string; destination?: string; network?: string; upload: number; download: number; startedAt?: string}[]};
 logs: {sequence: number; occurredAt: string; level: string; message: string}[]; diagnostics: {code: string; state: string; message: string}[]; dns: {name: string; addresses: string[]; expiresAt: string}[];
 probe?: {nodeId: string; latencyMilliseconds: number};
}

export interface LocalProxyInterceptionIntent {
  requestId: string;
  expectedGeneration: number;
  systemProxy: boolean;
  tun: boolean;
}
export interface LocalProxyInterceptionStatus {
  generation: number;
  desiredSystemProxy: boolean;
  desiredTUN: boolean;
  systemProxy: boolean;
  tun: boolean;
  state: 'inactive' | 'preparing' | 'active' | 'stopping' | 'suspended' | 'cleanup_pending' | 'failed';
  reasonCode?: string;
  cleanupPending: boolean;
  observedAt: string;
  capabilities: { systemProxy: boolean; tun: boolean; reasonCode?: string };
  impact: { systemProxyScope?: string; networkService?: string; ipv4: boolean; ipv6: boolean; dns: boolean };
}

export type NetworkDoctorStatus = "ok" | "warning" | "error";

export interface NetworkDoctorCheck {
  id: "nic" | "dns" | "wintun_runtime" | "certificates" | "gateway" | "coexistence" | string;
  title: string;
  status: NetworkDoctorStatus;
  code: string;
  summary: string;
  remediation?: string;
  latencyMs?: number;
  details?: Record<string, unknown>;
}

export interface NetworkDoctorReport {
  checkedAt: string;
  overallStatus: NetworkDoctorStatus;
  platform: string;
  arch: string;
  appVersion: string;
  serverUrl: string;
  hostedAlias?: string;
  checks: NetworkDoctorCheck[];
}

export interface NetworkDoctorHealStep {
  step: "reset_local_interception" | "flush_dns_cache" | "recover_vpn_proxy_session" | "reverify_connectivity" | string;
  status: "completed" | "skipped" | "failed" | string;
  summary: string;
  durationMs: number;
}

export interface NetworkDoctorHealReport {
  healedAt: string;
  overallStatus: NetworkDoctorStatus;
  steps: NetworkDoctorHealStep[];
  postCheck: NetworkDoctorReport;
}

export interface NetworkDoctorExportResult {
  exportedAt: string;
  filePath: string;
  fileName: string;
  bundle: Record<string, unknown>;
}

export type HostedAppKind = 'static' | 'dynamic'
export type HostedAppStatus = 'draft' | 'online' | 'offline' | 'suspended_by_admin'
export type HostedAppRevisionStatus = 'uploading' | 'validating' | 'ready' | 'failed' | 'evicted'
export type HostedAppVisibilityMode = 'private' | 'selected' | 'organization'
export type HostedAppVisibilityApprovalStatus = 'pending' | 'approved' | 'rejected' | 'withdrawn' | 'invalidated'

export interface HostedAppVisibilityScope {
  mode: HostedAppVisibilityMode
  userIds?: string[]
  teamIds?: string[]
}

export interface HostedAppVisibilityInput {
  mode: HostedAppVisibilityMode
  userIds?: string[]
  teamIds?: string[]
}

export interface HostedAppUserSummary {
  userId: string
  displayName: string
  avatarUrl?: string
  teamNames: string[]
}

export interface HostedAppVisibilityApproval {
  id: string
  appId: string
  appName: string
  appDnsLabel: string
  requesterUserId: string
  requesterProfile?: HostedAppUserSummary
  currentVisibility: HostedAppVisibilityScope
  requestedVisibility: HostedAppVisibilityScope
  baseRouteGeneration: number
  policyVersion: number
  status: HostedAppVisibilityApprovalStatus
  reason?: string
  reviewerUserId?: string
  reviewComment?: string
  invalidationReason?: string
  createdAt: string
  updatedAt: string
  decidedAt?: string
}

export interface PortalHostedAppItem {
  id: string
  name: string
  description: string
  kind: HostedAppKind
  dnsLabel: string
  host: string
  url: string
  author: HostedAppUserSummary
  updatedAt: string
}

export interface PortalHostedAppAuthorSummary {
  userId: string
  displayName: string
  avatarUrl?: string
  teamNames: string[]
  visibleAppCount: number
}

export interface PortalHostedAppCatalog {
  items: PortalHostedAppItem[]
  authors: PortalHostedAppAuthorSummary[]
  selectedAuthor?: PortalHostedAppAuthorSummary
  myAppsCount: number
  total: number
}

export interface AppHostingAudienceUser {
  id: string
  username: string
  displayName: string
  department?: string
}

export interface AppHostingAudienceTeam {
  id: string
  name: string
  slug?: string
}

export interface AppHostingAudienceCandidates {
  users: AppHostingAudienceUser[]
  teams: AppHostingAudienceTeam[]
}

export interface HostedApp {
  id: string
  name: string
  description?: string
  kind: HostedAppKind
  dnsLabel: string
  host: string
  url: string
  spaFallback: boolean
  ownerUserId: string
  ownerProfile?: HostedAppUserSummary
  maintainerUserIds: string[]
  maintainers?: HostedAppUserSummary[]
  visibility: HostedAppVisibilityScope
  pendingVisibilityApproval?: HostedAppVisibilityApproval
  status: HostedAppStatus
  suspendedReason?: string
  activeRevisionId?: string
  activeRevisionNumber?: number
  totalBytes?: number
  routeGeneration: number
  createdAt: string
  updatedAt: string
}

export interface HostedAppRevision {
  id: string
  appId: string
  revisionNumber: number
  description?: string
  kind: HostedAppKind
  status: HostedAppRevisionStatus
  bundleSha256: string
  fileCount: number
  totalBytes: number
  spaFallback: boolean
  storageIntegrationId?: string
  storagePrefix?: string
  failureStage?: string
  failureReason?: string
  idempotencyKey?: string
  createdBy: string
  createdAt: string
  activatedAt?: string
}

export type WorkspaceHostedAppSourceKind = 'personal_environment' | 'conversation_artifact'

export interface WorkspaceHostedAppSource {
  kind: WorkspaceHostedAppSourceKind
  sourcePath?: string
  assistantId?: string
  environmentVersion?: number
  sessionId?: string
  artifactId?: string
  entryFileName?: string
}

export interface WorkspaceHostedAppDeploymentRequest {
  appId?: string
  kind?: HostedAppKind
  name?: string
  slug?: string
  description?: string
  spaFallback?: boolean
  visibility?: HostedAppVisibilityInput
  visibilityReason?: string
  source: WorkspaceHostedAppSource
  idempotencyKey: string
}

export interface WorkspaceHostedAppDeploymentResult {
  app: HostedApp
  revision: HostedAppRevision
  created: boolean
}

export type PortalInboxCategory = 'delivery' | 'app_hosting' | 'network_access' | 'heya' | 'ai_gateway'
export type PortalInboxView = 'actionable' | 'submitted' | 'all'
export type PortalInboxItemStatus = 'pending' | 'approved' | 'rejected' | 'replied' | 'invalidated' | 'expired'
export type PortalInboxItemPriority = 'normal' | 'high' | 'urgent'
export type PortalInboxItemRiskLevel = 'low' | 'medium' | 'high' | 'critical'
export type PortalInboxDecisionAction = 'approve' | 'reject' | 'reply'

export interface PortalInboxMetadataEntry {
  key: string
  label: string
  value: string
}

export interface PortalInboxItem {
  id: string
  sourceId: string
  category: PortalInboxCategory
  subKind: string
  title: string
  summary: string
  status: PortalInboxItemStatus
  priority: PortalInboxItemPriority
  canApprove: boolean
  canReject: boolean
  requiresReasonOnReject: boolean
  targetPath: string
  createdAt: string
  requesterId?: string
  requesterName?: string
  requesterDepartment?: string
  resourceName?: string
  environmentOrScope?: string
  riskLevel?: PortalInboxItemRiskLevel
  canReply?: boolean
  expectedDigest?: string
  metadata?: PortalInboxMetadataEntry[]
  expiresAt?: string
}

export interface PortalInboxCounts {
  totalActionable: number
  submittedPending: number
  delivery: number
  appHosting: number
  networkAccess: number
  heya: number
  aiGateway: number
}

export interface PortalInboxDegradedSource {
  category: PortalInboxCategory
  reason: string
}

export interface PortalInboxList {
  items: PortalInboxItem[]
  counts: PortalInboxCounts
  degradedSources: PortalInboxDegradedSource[]
}

export interface PortalInboxDecisionInput {
  decision: PortalInboxDecisionAction
  reason?: string
  replyContent?: string
  expectedDigest?: string
}

export interface PortalInboxDecisionResult {
  id: string
  category: PortalInboxCategory
  decision: PortalInboxDecisionAction
  status: PortalInboxItemStatus
  decidedAt: string
  message?: string
}
