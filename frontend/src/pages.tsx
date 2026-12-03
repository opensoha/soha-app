import { ProxyWorkbenchPanel } from '@/proxy/workbench'
import { ChannelControlsPanel } from '@/channel-controls-panel'
import { ManagedVPNPanel } from "@/vpn-panel";
import { AdmissionPanel } from "@/admission-panel";
import { NetworkDoctorPanel } from "@/network-doctor";
import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  ApiOutlined,
  CheckOutlined,
  CloudServerOutlined,
  DownloadOutlined,
  FolderOpenOutlined,
  LinkOutlined,
  LockOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SyncOutlined,
  UserOutlined,
  WifiOutlined,
} from "@ant-design/icons";
import {
  Alert,
  App,
  Avatar,
  Button,
  Descriptions,
  Empty,
  Form,
  Input,
  Modal,
  Progress,
  Result,
  Segmented,
  Select,
  Skeleton,
  Space,
  Spin,
  Tag,
} from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useOutletContext, useSearchParams } from "react-router-dom";
import {
  ApiError,
  changePassword,
  getAnnouncementInbox,
  getAuthProviders,
  getBootstrap,
  getLoginOptions,
  getNetworkAdmissionChoices,
  getProfile,
  loginWithProvider,
  loginWithPassword,
  markAnnouncementRead,
  updateProfile,
} from "@/api";
import { applyBranding } from "@/branding";
import { type Text, useText } from "@/i18n";
import { networkChoiceScope } from "@/network-choice-preferences";
import {
  HostError,
  type EndpointOnboardingStatus,
  activateServerSwitch,
  checkForUpdates,
  checkServer,
  clearMihomoApp,
  configureServer,
  configureMihomoApp,
  getHostState,
  getMihomoAppStatus,
  getNetworkLinkStatus,
  getNetworkStatus,
  getUpdateStatus,
  getSoftwareTask,
  installUpdate,
  installSoftware,
  listSoftware,
  macNetworkService,
  openBrowserURL,
  openLogDirectory,
  prepareServerSwitch,
  refreshMihomoApp,
  resetServerConfiguration,
  retryHostedAllocation,
  selectMihomoApp,
} from "@/native/host";
import {
  type LocaleCode,
  type PortalCardSize,
  type ThemeMode,
  useAppStore,
} from "@/store";
import {
  avatarURL,
  displayName,
  type AuthProvider,
  type ConnectionCheck,
  type HostState,
  type ProfileUpdate,
  type SoftwarePackage,
  type SoftwareTaskState,
} from "@/types";

export function ConnectionPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const text = useText();
  const [form] = Form.useForm<{ serverUrl: string }>();
  const [pending, setPending] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const host = useAppStore((state) => state.host);
  const connection = useAppStore((state) => state.connection);
  const session = useAppStore((state) => state.session);
  const setHost = useAppStore((state) => state.setHost);
  const setConnection = useAppStore((state) => state.setConnection);
  const clearSession = useAppStore((state) => state.clearSession);

  useEffect(() => {
    if (host) {
      form.setFieldValue("serverUrl", host.serverUrl);
      return;
    }
    void getHostState()
      .then((state) => {
        setHost(state);
        form.setFieldValue("serverUrl", state.serverUrl);
      })
      .catch(() => setLocalError(text.offlineHelp));
  }, [form, host, setHost, text.offlineHelp]);

  const connect = async ({ serverUrl }: { serverUrl: string }) => {
    let preparedConnection: ConnectionCheck | null = null;
    setPending(true);
    setLocalError(null);
    setConnection({ status: "checking", serverUrl });
    try {
      const checked = await checkServer(serverUrl);
      setConnection(checked);
      if (checked.code === "invalid_server_url") return;
      if (host && checked.serverUrl === host.serverUrl) {
        navigate(
          checked.status === "online" ? "/" : "/login",
          { replace: true },
        );
        return;
      }
      if (checked.status !== "online") {
        if (session) return;
        const nextHost = await configureServer(checked.serverUrl);
        clearSession();
        queryClient.clear();
        setHost(nextHost);
        setConnection(checked);
        navigate("/login", { replace: true });
        return;
      }
      await queryClient.cancelQueries();
      const prepared = await prepareServerSwitch(
        checked.serverUrl,
        session?.accessToken,
      );
      preparedConnection = prepared.connection;
      clearSession();
      queryClient.clear();
      const nextHost = await activateServerSwitch(prepared.activationToken);
      setHost(nextHost);
      setConnection(prepared.connection);
      navigate("/login", { replace: true });
    } catch (error) {
      const activated = preparedConnection
        ? await recoverHostAfterSwitch(
            preparedConnection,
            setHost,
            setConnection,
          ).catch(() => false)
        : false;
      if (activated) {
        navigate("/login", { replace: true });
      } else {
        setLocalError(readableError(error, text));
      }
    } finally {
      setPending(false);
    }
  };

  const restoreDefaultServer = async () => {
    setPending(true);
    setLocalError(null);
    try {
      const nextHost = await resetServerConfiguration();
      setHost(nextHost);
      setConnection({ status: "unconfigured", serverUrl: nextHost.serverUrl });
      queryClient.clear();
      navigate("/login", { replace: true });
    } catch (error) {
      setLocalError(readableError(error, text));
    } finally {
      setPending(false);
    }
  };

  const connectionCopy =
    connection &&
    connection.status !== "online" &&
    connection.status !== "checking"
      ? connectionMessage(connection, text)
      : null;

  return (
    <div className="connection-screen" data-platform={host?.app.platform}>
      <header className="connection-header">
        <img alt="" aria-hidden="true" className="brand-mark" src="/logo.svg" />
        <strong>{text.appName}</strong>
      </header>
      <main className="connection-main">
        <section className="connection-panel">
          <CloudServerOutlined className="connection-icon" />
          <h1>{text.connectTitle}</h1>
          <p>{text.connectDescription}</p>
          {connectionCopy ? (
            <Alert
              description={connectionCopy.description}
              showIcon
              title={connectionCopy.title}
              type="warning"
            />
          ) : null}
          {localError ? (
            <Alert showIcon title={localError} type="error" />
          ) : null}
          <Form
            form={form}
            layout="vertical"
            onFinish={connect}
            requiredMark={false}
          >
            <Form.Item
              label={text.serverAddress}
              name="serverUrl"
              rules={[{ required: true, message: text.invalidAddress }]}
            >
              <Input
                autoCapitalize="none"
                autoComplete="url"
                autoCorrect="off"
                disabled={host?.managedByEnvironment}
                placeholder="https://soha.example.com"
                spellCheck={false}
              />
            </Form.Item>
            {host?.managedByEnvironment ? (
              <p className="field-note">{text.managedAddress}</p>
            ) : null}
            <Button block htmlType="submit" loading={pending} type="primary">
              {connection && connection.status !== "unconfigured"
                ? text.retry
                : text.connect}
            </Button>
          </Form>
          {!session && !host?.managedByEnvironment && host?.configurationSource === "saved" ? (
            <Button block disabled={pending} onClick={() => void restoreDefaultServer()}>
              {text.restoreDefaultServer}
            </Button>
          ) : null}
        </section>
      </main>
    </div>
  );
}

export function LoginPage() {
  const navigate = useNavigate();
  const { message } = App.useApp();
  const text = useText();
  const [pending, setPending] = useState(false);
  const [providerPending, setProviderPending] = useState<AuthProvider | null>(
    null,
  );
  const authAttemptPending = useRef(false);
  const providerController = useRef<AbortController | null>(null);
  const host = useAppStore((state) => state.host);
  const connection = useAppStore((state) => state.connection);
  const setHost = useAppStore((state) => state.setHost);
  const setConnection = useAppStore((state) => state.setConnection);
  const commitSession = useAppStore((state) => state.commitSession);
  const hostedUnassigned =
    host?.configurationSource === "hosted" &&
    host.hostedAllocation?.status !== "resolved";
  const optionsQuery = useQuery({
    queryKey: ["auth", "login-options", host?.serverUrl],
    queryFn: getLoginOptions,
    enabled: !hostedUnassigned,
  });
  const providersQuery = useQuery({
    queryKey: ["auth", "providers", host?.serverUrl],
    queryFn: getAuthProviders,
    enabled: !hostedUnassigned,
  });
  const options = optionsQuery.data;
  const providers = (providersQuery.data || []).filter(
    (provider) =>
      provider.enabled &&
      provider.type !== "password" &&
      typeof provider.id === "string" &&
      provider.id,
  );
  const passwordEnabled = options?.localPasswordLoginEnabled !== false;

  useEffect(() => {
    if (options?.branding) applyBranding(options.branding);
  }, [options?.branding]);

  useEffect(() => () => providerController.current?.abort(), []);

  const login = async (values: { login: string; password: string }) => {
    try {
      const session = await loginWithPassword(values.login, values.password);
      const bootstrap = await getBootstrap();
      commitSession(session, bootstrap);
      applyBranding(bootstrap.branding);
      navigate("/home", { replace: true });
    } catch (error) {
      const isCredentialError =
        error instanceof ApiError &&
        (error.status === 401 || error.status === 403);
      message.error(
        isCredentialError ? text.loginFailed : readableError(error, text),
      );
    } finally {
      authAttemptPending.current = false;
      setPending(false);
    }
  };

  const loginProvider = async (provider: AuthProvider) => {
    if (!provider.id || authAttemptPending.current) return;
    authAttemptPending.current = true;
    const controller = new AbortController();
    providerController.current = controller;
    setProviderPending(provider);
    try {
      const session = await loginWithProvider(provider.id, controller.signal);
      const bootstrap = await getBootstrap();
      commitSession(session, bootstrap);
      applyBranding(bootstrap.branding);
      navigate("/home", { replace: true });
    } catch (error) {
      if (!controller.signal.aborted) message.error(readableError(error, text));
    } finally {
      if (providerController.current === controller) {
        providerController.current = null;
        setProviderPending(null);
      }
      authAttemptPending.current = false;
    }
  };

  const cancelProviderLogin = () => {
    providerController.current?.abort();
    providerController.current = null;
    setProviderPending(null);
  };

  const { mutate: retryLoginAllocation, isPending: allocationPending } = useMutation({
    mutationFn: retryHostedAllocation,
    onSuccess: (nextHost) => {
      setHost(nextHost);
      if (nextHost.hostedAllocation?.status === "resolved") {
        setConnection({ status: "checking", serverUrl: nextHost.serverUrl });
      }
    },
    onError: (error) => message.error(readableError(error, text)),
  });
  useEffect(() => {
    if (hostedUnassigned && host?.hostedAllocation?.status === "unassigned") {
      retryLoginAllocation();
    }
  }, [hostedUnassigned, host?.hostedAllocation?.status, retryLoginAllocation]);

  const loginOptionsUnavailable =
    optionsQuery.isError || providersQuery.isError;
  const connectionCopy =
    connection &&
    connection.status !== "online" &&
    connection.status !== "checking"
      ? connectionMessage(connection, text)
      : null;
  const logo = options?.branding?.loginLogoUrl;
  return (
    <div className="login-screen" data-platform={host?.app.platform}>
      <header className="login-titlebar">
        <div className="login-brand">
          <img
            alt=""
            aria-hidden="true"
            className="brand-mark"
            src="/logo.svg"
          />
          <strong>{options?.branding?.appTitle || text.appName}</strong>
        </div>
      </header>
      <main className="login-main">
        <section className="login-panel">
          {logo ? <img alt="" className="login-logo" src={logo} /> : null}
          <h1>
            {providerPending ? text.organizationLoginWaiting : text.loginTitle}
          </h1>
          <p>
            {providerPending ? providerPending.name : text.loginDescription}
          </p>
          <div className="login-server">
            <i />{" "}
            {hostedUnassigned
              ? text.hostedAllocationUnassigned
              : host?.serverUrl}
          </div>
          {!hostedUnassigned && (connectionCopy || loginOptionsUnavailable) ? (
            <Alert
              action={(
                <Button
                  onClick={() =>
                    void Promise.all([
                      optionsQuery.refetch(),
                      providersQuery.refetch(),
                    ])
                  }
                  size="small"
                >
                  {text.retry}
                </Button>
              )}
              description={connectionCopy?.description || text.offlineHelp}
              showIcon
              title={connectionCopy?.title || text.offlineTitle}
              type="warning"
            />
          ) : null}
          {hostedUnassigned ? (
            <Alert
              action={(
                <Button loading={allocationPending} onClick={() => retryLoginAllocation()} size="small">
                  {text.hostedAllocationRetry}
                </Button>
              )}
              description={text.hostedAllocationHelp}
              showIcon
              title={text.hostedAllocationFailed}
              type="warning"
            />
          ) : null}
          {host?.app.platform === "darwin" ? <MacNetworkAuthorization allowDisable showSetup={hostedUnassigned} /> : null}
          {hostedUnassigned && host?.app.platform === "linux" ? (
            <Alert title={text.networkLinuxServiceSetup} type="info" />
          ) : null}
          {providerPending ? (
            <div aria-live="polite" className="provider-waiting" role="status">
              <Spin size="large" />
              <span>{text.organizationLoginHelp}</span>
              <Button onClick={cancelProviderLogin}>{text.cancel}</Button>
            </div>
          ) : (
            <>
              {!passwordEnabled ? (
                <Alert showIcon title={text.passwordDisabled} type="info" />
              ) : null}
              {passwordEnabled ? (
                <Form
                  layout="vertical"
                  onFinish={login}
                  onFinishFailed={() => {
                    authAttemptPending.current = false;
                    setPending(false);
                  }}
                  onSubmitCapture={(event) => {
                    if (authAttemptPending.current) {
                      event.preventDefault();
                      return;
                    }
                    authAttemptPending.current = true;
                    setPending(true);
                  }}
                  requiredMark={false}
                >
                  <Form.Item
                    label={text.username}
                    name="login"
                    rules={[{ required: true, message: text.username }]}
                  >
                    <Input autoComplete="username" prefix={<UserOutlined />} />
                  </Form.Item>
                  <Form.Item
                    label={text.password}
                    name="password"
                    rules={[{ required: true, message: text.password }]}
                  >
                    <Input.Password
                      autoComplete="current-password"
                      prefix={<LockOutlined />}
                    />
                  </Form.Item>
                  <Button
                    block
                    htmlType="submit"
                    loading={pending}
                    type="primary"
                  >
                    {text.signIn}
                  </Button>
                </Form>
              ) : null}
              {providers.length ? (
                <div
                  aria-label={text.organizationLogin}
                  className="provider-list"
                >
                  <span>{text.organizationLogin}</span>
                  {providers.map((provider) => (
                    <Button
                      block
                      disabled={pending}
                      icon={<SafetyCertificateOutlined />}
                      key={provider.id}
                      onClick={() => void loginProvider(provider)}
                    >
                      {provider.name}
                    </Button>
                  ))}
                </div>
              ) : null}
              <Button
                block
                disabled={pending}
                onClick={() => navigate("/connect")}
                type="link"
              >
                {text.backToConnection}
              </Button>
            </>
          )}
        </section>
      </main>
    </div>
  );
}

export function HomePage() {
  const text = useText();
  const queryClient = useQueryClient();
  const host = useAppStore((state) => state.host);
  const connection = useAppStore((state) => state.connection);
  const session = useAppStore((state) => state.session);
  const bootstrap = useAppStore((state) => state.bootstrap);
  const user = bootstrap?.currentUser || session?.user;
  const permissions = bootstrap?.permissionSnapshot.permissionKeys || [];
  const canReadAnnouncements =
    permissions.includes("system.announcements.view") ||
    permissions.includes("identity.portal.view");
  const inboxQuery = useQuery({
    queryKey: ["announcements", "inbox"],
    queryFn: () => getAnnouncementInbox(5),
    enabled: canReadAnnouncements && connection?.status === "online",
  });
  const readMutation = useMutation({
    mutationFn: markAnnouncementRead,
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: ["announcements", "inbox"] }),
  });

  return (
    <Page
      title={`${text.greeting}, ${displayName(user)}`}
      description={text.homeDescription}
    >
      <section className="status-band" aria-label={text.sessionStatus}>
        <div>
          <CloudServerOutlined />
          <span>
            <small>{text.currentServer}</small>
            <strong title={host?.serverUrl}>{host?.serverUrl || "-"}</strong>
          </span>
        </div>
        <div className={`connection-state ${connection?.status || "checking"}`}>
          <SafetyCertificateOutlined />
          <span>
            <small>{text.sessionStatus}</small>
            <strong>
              {connection
                ? connectionMessage(connection, text).title
                : text.checking}
            </strong>
          </span>
        </div>
        <div>
          <UserOutlined />
          <span>
            <small>{text.signedInAs}</small>
            <strong>{user?.email || "-"}</strong>
          </span>
        </div>
      </section>
      <section className="page-section">
        <header className="section-heading">
          <h2>{text.announcements}</h2>
          {inboxQuery.data?.unreadCount ? (
            <Tag color="blue">
              {inboxQuery.data.unreadCount} {text.unread}
            </Tag>
          ) : null}
        </header>
        {!canReadAnnouncements ? (
          <Empty
            description={text.announcementNoAccess}
            image={Empty.PRESENTED_IMAGE_SIMPLE}
          />
        ) : null}
        {inboxQuery.isLoading ? (
          <Skeleton active paragraph={{ rows: 3 }} />
        ) : null}
        {inboxQuery.isError ? (
          <Alert
            action={
              <Button onClick={() => void inboxQuery.refetch()} size="small">
                {text.retry}
              </Button>
            }
            description={readableError(inboxQuery.error, text)}
            showIcon
            title={text.announcementServiceUnavailable}
            type="warning"
          />
        ) : null}
        {inboxQuery.data && !inboxQuery.data.items.length ? (
          <Empty
            description={text.noAnnouncements}
            image={Empty.PRESENTED_IMAGE_SIMPLE}
          />
        ) : null}
        {inboxQuery.data?.items.length ? (
          <div className="announcement-list">
            {inboxQuery.data.items.map((announcement) => (
              <article
                className={announcement.isRead ? "" : "unread"}
                key={announcement.id}
              >
                <div>
                  <h3>{announcement.title}</h3>
                  <p>{announcement.summary}</p>
                </div>
                {!announcement.isRead ? (
                  <Button
                    aria-label={`${text.markRead}: ${announcement.title}`}
                    icon={<CheckOutlined />}
                    loading={
                      readMutation.isPending &&
                      readMutation.variables === announcement.id
                    }
                    onClick={() => readMutation.mutate(announcement.id)}
                    title={text.markRead}
                    type="text"
                  />
                ) : null}
              </article>
            ))}
          </div>
        ) : null}
      </section>
    </Page>
  );
}

export function SoftwarePage() {
  const { message } = App.useApp();
  const text = useText();
  const session = useAppStore((state) => state.session);
  const [selected, setSelected] = useState<SoftwarePackage | null>(null);
  const [taskId, setTaskId] = useState<string | null>(null);
  const catalogQuery = useQuery({
    queryKey: ["software"],
    queryFn: () => listSoftware(session!.accessToken),
    enabled: Boolean(session),
  });
  const taskQuery = useQuery({
    queryKey: ["software", "task", taskId],
    queryFn: () => getSoftwareTask(taskId!),
    enabled: Boolean(taskId),
    refetchInterval: (query) => {
      const state = query.state.data?.task.state;
      return query.state.status === "error" ||
        state === "completed" ||
        state === "failed"
        ? false
        : 250;
    },
  });
  const installMutation = useMutation({
    mutationFn: (software: SoftwarePackage) =>
      installSoftware(software.id, session!.accessToken),
    onSuccess: (result) => {
      setSelected(null);
      setTaskId(result.task.id);
    },
    onError: (error) => message.error(readableError(error, text)),
  });
  const task = taskQuery.data?.task || installMutation.data?.task;
  const taskActive = Boolean(
    task && task.state !== "completed" && task.state !== "failed",
  );
  const taskLabels: Record<SoftwareTaskState, string> = {
    queued: text.softwareQueued,
    downloading: text.softwareDownloading,
    verifying: text.softwareVerifying,
    opening: text.softwareOpening,
    completed: text.softwareCompleted,
    failed: text.softwareFailed,
  };

  return (
    <Page title={text.software}>
      <section>
        {catalogQuery.isLoading ? (
          <Skeleton active paragraph={{ rows: 6 }} />
        ) : null}
        {catalogQuery.isError ? (
          <Alert
            action={
              <Button onClick={() => void catalogQuery.refetch()} size="small">
                {text.retry}
              </Button>
            }
            description={readableError(catalogQuery.error, text)}
            showIcon
            title={text.softwareLoadFailed}
            type="warning"
          />
        ) : null}
        {catalogQuery.data && !catalogQuery.data.items.length ? (
          <Empty
            description={text.noSoftware}
            image={Empty.PRESENTED_IMAGE_SIMPLE}
          />
        ) : null}
        {catalogQuery.data?.items.length ? (
          <div role="list">
            {catalogQuery.data.items.map((software) => (
              <div key={software.id} role="listitem">
                <SettingRow
                  description={software.description}
                  label={`${software.name} · ${software.version}`}
                >
                  <Space wrap>
                    <Tag>
                      {text.publisher}: {software.publisher}
                    </Tag>
                    {software.category ? (
                      <Tag>
                        {text.category}: {software.category}
                      </Tag>
                    ) : null}
                    <Tag>
                      {text.size}: {software.size.toLocaleString()} {text.bytes}
                    </Tag>
                    <Tag color="green">{text.softwareCompatible}</Tag>
                    <Button
                      disabled={taskActive || installMutation.isPending}
                      icon={<DownloadOutlined />}
                      loading={
                        installMutation.isPending &&
                        installMutation.variables?.id === software.id
                      }
                      onClick={() => setSelected(software)}
                      type="primary"
                    >
                      {text.install}
                    </Button>
                  </Space>
                </SettingRow>
              </div>
            ))}
          </div>
        ) : null}
      </section>
      {task ? (
        <section aria-live="polite" className="page-section">
          <header className="section-heading">
            <h2>{text.installProgress}</h2>
            <Tag
              color={
                task.state === "failed"
                  ? "red"
                  : task.state === "completed"
                    ? "green"
                    : "blue"
              }
            >
              {taskLabels[task.state]}
            </Tag>
          </header>
          <strong>{task.name}</strong>
          <Progress
            aria-label={taskLabels[task.state]}
            percent={task.progress}
            status={
              task.state === "failed"
                ? "exception"
                : task.state === "completed"
                  ? "success"
                  : "active"
            }
          />
          <p>{task.message}</p>
          {taskQuery.isError ? (
            <Alert
              action={
                <Button onClick={() => void taskQuery.refetch()} size="small">
                  {text.retry}
                </Button>
              }
              description={readableError(taskQuery.error, text)}
              showIcon
              type="warning"
            />
          ) : null}
        </section>
      ) : null}
      <Modal
        cancelButtonProps={{ disabled: installMutation.isPending }}
        cancelText={text.cancel}
        confirmLoading={installMutation.isPending}
        destroyOnHidden
        mask={{ closable: false }}
        okText={text.installAndOpen}
        onCancel={() => {
          if (!installMutation.isPending) setSelected(null);
        }}
        onOk={() => {
          if (selected) installMutation.mutate(selected);
        }}
        open={Boolean(selected)}
        title={text.installSoftware}
      >
        <Descriptions
          column={1}
          items={
            selected
              ? [
                  {
                    key: "name",
                    label: text.software,
                    children: selected.name,
                  },
                  {
                    key: "publisher",
                    label: text.publisher,
                    children: selected.publisher,
                  },
                  {
                    key: "version",
                    label: text.version,
                    children: selected.version,
                  },
                  {
                    key: "size",
                    label: text.size,
                    children: `${selected.size.toLocaleString()} ${text.bytes}`,
                  },
                ]
              : []
          }
          size="small"
        />
        <Alert description={text.installWarning} showIcon type="warning" />
      </Modal>
    </Page>
  );
}

export function ProfilePage() {
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const text = useText();
  const [profileForm] = Form.useForm<ProfileUpdate>();
  const [passwordForm] = Form.useForm<{
    currentPassword: string;
    newPassword: string;
    confirmPassword: string;
  }>();
  const session = useAppStore((state) => state.session);
  const updateSummary = useAppStore((state) => state.updateProfileSummary);
  const profileQuery = useQuery({
    queryKey: ["auth", "profile"],
    queryFn: getProfile,
  });
  const profile = profileQuery.data;
  const updateMutation = useMutation({
    mutationFn: updateProfile,
    onSuccess: (updated) => {
      updateSummary(updated);
      queryClient.setQueryData(["auth", "profile"], updated);
      message.success(text.profileSaved);
    },
    onError: (error) => message.error(readableError(error, text)),
  });
  const passwordMutation = useMutation({
    mutationFn: (input: { currentPassword: string; newPassword: string }) =>
      changePassword(input.currentPassword, input.newPassword),
    onSuccess: () => {
      passwordForm.resetFields();
      message.success(text.passwordChanged);
    },
    onError: (error) => message.error(readableError(error, text)),
  });

  useEffect(() => {
    if (!profile) return;
    profileForm.setFieldsValue({
      displayName: profile.displayName,
      email: profile.email,
      phone: profile.phone,
      avatarUrl: profile.avatarUrl,
      avatarFit: profile.avatarFit || "cover",
    });
  }, [profile, profileForm]);

  if (profileQuery.isLoading)
    return (
      <Page title={text.profile}>
        <Skeleton active paragraph={{ rows: 8 }} />
      </Page>
    );
  if (profileQuery.isError || !profile) {
    return (
      <Page title={text.profile}>
        <Result
          extra={
            <Button onClick={() => void profileQuery.refetch()}>
              {text.retry}
            </Button>
          }
          status="error"
          title={text.offlineTitle}
        />
      </Page>
    );
  }
  const hasPasswordIdentity = profile.identities.some(
    (identity) => identity.providerType === "password",
  );

  return (
    <Page title={text.profile}>
      <section className="profile-summary">
        <Avatar
          icon={<UserOutlined />}
          size={72}
          src={profile.avatarUrl || avatarURL(session?.user)}
        />
        <div>
          <h2>{profile.displayName || profile.username}</h2>
          <p>{profile.email}</p>
          <Tag color="success">{profile.status}</Tag>
        </div>
      </section>
      <section className="page-section">
        <h2>{text.account}</h2>
        <Descriptions
          column={2}
          items={[
            {
              key: "username",
              label: text.username,
              children: profile.username,
            },
            {
              key: "roles",
              label: text.roles,
              children: profile.roles.join(", ") || text.noValue,
            },
            {
              key: "teams",
              label: text.teams,
              children: profile.teams.join(", ") || text.noValue,
            },
            {
              key: "projects",
              label: text.projects,
              children: profile.projects.join(", ") || text.noValue,
            },
            {
              key: "identities",
              label: text.identities,
              span: 2,
              children:
                profile.identities
                  .map(
                    (identity) =>
                      identity.displayName ||
                      identity.providerId ||
                      identity.providerType,
                  )
                  .join(", ") || text.noValue,
            },
          ]}
        />
      </section>
      <section className="page-section form-section">
        <h2>{text.edit}</h2>
        <Form
          form={profileForm}
          layout="vertical"
          onFinish={(values) => updateMutation.mutate(values)}
          requiredMark={false}
        >
          <div className="form-grid">
            <Form.Item
              label={text.displayName}
              name="displayName"
              rules={[{ required: true, message: text.displayName }]}
            >
              <Input autoComplete="name" />
            </Form.Item>
            <Form.Item
              label={text.email}
              name="email"
              rules={[{ required: true, type: "email", message: text.email }]}
            >
              <Input autoComplete="email" type="email" />
            </Form.Item>
            <Form.Item label={text.phone} name="phone">
              <Input autoComplete="tel" />
            </Form.Item>
            <Form.Item label={text.avatarFit} name="avatarFit">
              <Select
                options={[
                  { label: text.avatarCover, value: "cover" },
                  { label: text.avatarContain, value: "contain" },
                ]}
              />
            </Form.Item>
            <Form.Item
              className="span-two"
              label={text.avatarUrl}
              name="avatarUrl"
            >
              <Input autoComplete="photo" type="url" />
            </Form.Item>
          </div>
          <Button
            htmlType="submit"
            loading={updateMutation.isPending}
            type="primary"
          >
            {text.save}
          </Button>
        </Form>
      </section>
      <section className="page-section form-section">
        <h2>{text.changePassword}</h2>
        {!hasPasswordIdentity ? (
          <Alert showIcon title={text.externalPassword} type="info" />
        ) : (
          <Form
            form={passwordForm}
            layout="vertical"
            onFinish={(values) =>
              passwordMutation.mutate({
                currentPassword: values.currentPassword,
                newPassword: values.newPassword,
              })
            }
            requiredMark={false}
          >
            <input
              autoComplete="username"
              hidden
              name="username"
              readOnly
              type="text"
              value={profile.username}
            />
            <div className="form-grid">
              <Form.Item
                label={text.currentPassword}
                name="currentPassword"
                rules={[{ required: true, message: text.currentPassword }]}
              >
                <Input.Password autoComplete="current-password" />
              </Form.Item>
              <span />
              <Form.Item
                label={text.newPassword}
                name="newPassword"
                rules={[{ required: true, min: 8, message: text.newPassword }]}
              >
                <Input.Password autoComplete="new-password" />
              </Form.Item>
              <Form.Item
                dependencies={["newPassword"]}
                label={text.confirmPassword}
                name="confirmPassword"
                rules={[
                  { required: true, message: text.confirmPassword },
                  ({ getFieldValue }) => ({
                    validator: (_, value) =>
                      !value || getFieldValue("newPassword") === value
                        ? Promise.resolve()
                        : Promise.reject(new Error(text.passwordMismatch)),
                  }),
                ]}
              >
                <Input.Password autoComplete="new-password" />
              </Form.Item>
            </div>
            <Button
              htmlType="submit"
              loading={passwordMutation.isPending}
              type="primary"
            >
              {text.changePassword}
            </Button>
          </Form>
        )}
      </section>
    </Page>
  );
}

type NetworkConnectionMedium = "wifi" | "wired";

type EndpointOnboardingControls = {
  status?: EndpointOnboardingStatus;
  working: boolean;
  retry: () => Promise<unknown>;
  change: (action: "remove" | "restart") => Promise<EndpointOnboardingStatus>;
};

function MacNetworkAuthorization({ allowDisable = false, showSetup = true }: { allowDisable?: boolean; showSetup?: boolean }) {
  const text = useText();
  const { modal } = App.useApp();
  const client = useQueryClient();
  const key = ["mac-network-service-authorization"];
  const authorization = useQuery({
    queryKey: key,
    queryFn: () => macNetworkService("status"),
    retry: false,
    refetchOnWindowFocus: "always",
    refetchInterval: (query) => query.state.data?.state === "requires_approval" ? 5_000 : false,
  });
  const change = useMutation({
    mutationFn: (action: "enable" | "disable") => macNetworkService(action),
    onSuccess: (status) => {
      client.setQueryData(key, status);
      void client.invalidateQueries({ queryKey: ["network-status"] });
      void client.invalidateQueries({ queryKey: ["endpoint-onboarding"] });
    },
  });
  const state = authorization.data?.state;
  if (state === "legacy" || state === "enabled" && !allowDisable) return null;
  if (!showSetup && state !== "enabled" && state !== "requires_approval") return null;
  if (state === "enabled") {
    return (
      <Button size="small" loading={change.isPending} onClick={() => modal.confirm({
        title: text.networkMacServiceDisable,
        content: text.networkMacServiceDisablePrompt,
        okText: text.networkMacServiceDisable,
        onOk: () => change.mutateAsync("disable"),
      })}>
        {text.networkMacServiceDisable}
      </Button>
    );
  }
  const error = authorization.isError || change.isError;
  if (authorization.isPending) return null;
  const description = error ? text.networkServiceAuthorizationError :
    state === "requires_approval" ? text.networkMacServiceApproval :
      state === "not_registered" ? text.networkMacServiceOptIn : text.networkMacServiceInstall;
  return (
    <Alert
      title={<span role="status">{description}</span>}
      type={error ? "warning" : "info"}
      action={state === "not_registered" || state === "requires_approval" ? (
        <Button size="small" onClick={() => change.mutate("enable")} loading={change.isPending}>
          {text.networkMacServiceEnable}
        </Button>
      ) : undefined}
    />
  );
}

export function NetworkPage() {
  const text = useText();
  const { modal } = App.useApp();
  const onboarding = useOutletContext<EndpointOnboardingControls | null>();
  const platform = useAppStore((state) => state.host?.app.platform);
  const managedPlatform = platform === "windows" || platform === "darwin" || platform === "linux";
  const service = useQuery({
    queryKey: ["network-status"],
    queryFn: getNetworkStatus,
    enabled: managedPlatform,
    retry: false,
    refetchInterval: 5_000,
  });
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedTab = searchParams.get("tab");
  const tab = requestedTab === "vpn" || requestedTab === "wired" || requestedTab === "proxy" ? requestedTab : "wifi";

  const enrollment = onboarding?.status;
  const enrollmentState = enrollment?.state;
  const recovery = service.data?.diagnostic === "endpoint_credentials_recovery_required" || enrollmentState === "recovery_required";
  const pending = enrollmentState === "pending";
  const conflict = enrollmentState === "conflict";
  const revoked = enrollmentState === "revoked";
  const removed = enrollmentState === "removed";
  const offline = enrollmentState === "offline";
  const reject = enrollmentState === "rejected" || enrollmentState === "expired";
  const canRemove = pending || recovery || enrollmentState === "expired" || enrollment?.code === "endpoint_onboarding_session_changed";
  const failed = conflict || revoked || offline || reject || recovery;
  const blocked = conflict || revoked || removed || recovery;
  const changeEnrollment = (action: "remove" | "restart") => {
    if (action === "restart") return onboarding?.change(action);
    modal.confirm({ title: text.networkOnboardingRemove, content: text.networkOnboardingRemovePrompt, okText: text.networkOnboardingRemove,
      okButtonProps: { danger: true }, onOk: () => onboarding?.change(action) });
  };
  const enrollmentNote = recovery ? text.networkOnboardingRecovery : conflict ? text.networkOnboardingOwnerConflict :
    revoked ? text.networkOnboardingRevoked : removed ? text.networkOnboardingRemoved : offline ? text.networkOnboardingOffline :
    enrollment?.code === "endpoint_onboarding_device_limit" ? text.networkOnboardingLimit : reject ? text.networkOnboardingRejected :
    pending ? text.networkOnboardingPending : onboarding?.working ? text.networkOnboardingWorking : text.networkAwaitingEnrollmentHint;
  const localNotice = managedPlatform ? (
    service.data?.state === "awaiting_enrollment" || blocked ? (
      <Alert title={text.networkAwaitingEnrollment} description={<span role="status">{enrollmentNote}</span>} type={failed ? "warning" : "info"} showIcon
        action={onboarding && (failed || pending || removed) ? <Space wrap>
          <Button size="small" loading={onboarding.working} onClick={() => {
            if (removed || recovery || revoked || enrollmentState === "expired") void changeEnrollment("restart");
            else void onboarding.retry();
          }}>{removed || recovery || revoked || enrollmentState === "expired" ? text.networkOnboardingRestart : text.retry}</Button>
          {canRemove ? <Button size="small" disabled={onboarding.working} onClick={() => changeEnrollment("remove")}>{text.networkOnboardingRemove}</Button> : null}
        </Space> : undefined} />
    ) : service.isError && platform !== "darwin" ? (
      <Alert
        title={text.networkServiceStopped}
        description={platform === "linux" ? text.networkLinuxServiceSetup : text.networkServiceRepair}
        action={<Button loading={service.isFetching} onClick={() => service.refetch()} size="small">{text.retry}</Button>}
        type="warning"
        showIcon
      />
    ) : null
  ) : null;

  return (
    <Page title={text.network}>
      <div className="network-hub">
        <div className="network-hub-header">
          <Segmented
            aria-label={text.network}
            block
            className="network-mode-segmented"
            onChange={(value) => setSearchParams(value === "wifi" ? {} : { tab: value })}
            options={[
              { label: text.vpn, value: "vpn", icon: <SafetyCertificateOutlined /> },
              { label: text.networkWifi, value: "wifi", icon: <WifiOutlined /> },
              { label: text.networkWired, value: "wired", icon: <ApiOutlined /> },
              { label: text.networkProxyTab, value: "proxy", icon: <LinkOutlined /> },
            ]}
            shape="round"
            value={tab}
          />
        </div>
        {platform === "darwin" ? <MacNetworkAuthorization allowDisable /> : null}
        {localNotice ?? (
          tab === "vpn" ? <SettingsPage view="vpn" /> :
            tab === "proxy" ? <ProxyPage /> : <NetworkAdmissionView medium={tab} />
        )}
        {!localNotice && managedPlatform && offline ? <Alert title={<span role="status">{text.networkOnboardingOffline}</span>} type="warning" showIcon /> : null}
        {!localNotice && managedPlatform && (enrollmentState === "enrolled" || offline) ? <Button size="small" disabled={onboarding?.working} onClick={() => changeEnrollment("remove")}>{text.networkOnboardingRemove}</Button> : null}
        <NetworkDoctorPanel />
      </div>
    </Page>
  );
}

function NetworkAdmissionView({ medium }: { medium: NetworkConnectionMedium }) {
  const text = useText();
  const host = useAppStore((state) => state.host);
  const userId = useAppStore((state) => state.session?.user.userId ?? state.bootstrap?.currentUser.userId ?? "");
  const deviceId = host?.app.deviceId || "";
  const scope = networkChoiceScope(host?.serverUrl || "", deviceId, userId);
  const optionsQuery = useQuery({
    queryKey: ["network-connection-options", scope],
    queryFn: () => getNetworkAdmissionChoices(deviceId),
    enabled: Boolean(deviceId),
    retry: 1,
    refetchInterval: 10_000,
  });
  const linkQuery = useQuery({
    queryKey: ["native-network-link"],
    queryFn: getNetworkLinkStatus,
    refetchInterval: 10_000,
    retry: false,
  });
  const options = optionsQuery.data?.items || [];

  const activeLink = !linkQuery.isError && linkQuery.data?.connected && linkQuery.data.medium === medium
    ? linkQuery.data
    : null;
  const linkStatus = linkQuery.isSuccess ? linkQuery.data : undefined;
  const linkKnown = Boolean(linkStatus?.known || linkStatus?.connected || linkStatus?.demo);
  const linkState = activeLink ? text.networkConnected
    : !linkKnown || (linkStatus?.connected && !linkStatus.medium)
      ? text.networkLinkUnknown : text.networkDisconnected;

  return (
    <section className="network-connection-panel network-connection-workspace" aria-label={medium === "wifi" ? text.networkWifi : text.networkWired}>
      {optionsQuery.isError ? (
        <Alert
          action={<Button onClick={() => optionsQuery.refetch()} size="small">{text.retry}</Button>}
          description={readableError(optionsQuery.error, text)}
          showIcon
          title={text.networkOptionsLoadFailed}
          type="warning"
        />
      ) : null}
      <AdmissionPanel
        key={scope}
        medium={medium}
        linkState={linkState}
        link={activeLink}
        options={options}
        bootstrapNetworks={optionsQuery.data?.bootstrapNetworks || []}
        optionsStatus={optionsQuery.isPending ? "loading" : optionsQuery.isError ? "error" : "ready"}
        linkKnownDisconnected={linkKnown && linkStatus?.connected === false}
        hasHealthyLink={linkStatus?.connected === true}
        scope={scope}
        wiredConnectSupported={host?.app.platform === "windows" || host?.app.platform === "linux"}
        enabled={["windows", "darwin", "linux"].includes(host?.app.platform ?? "")}
      />
    </section>
  );
}

type SettingsView = "settings" | "vpn" | "proxy";

function ProxyPage() {
  const chinese = useAppStore((state) => state.locale) === "zh_CN";
  return (
    <>
      <ProxyWorkbenchPanel />
      <details>
        <summary>{chinese ? "订阅与兼容设置" : "Subscription settings"}</summary>
        <SettingsPage view="proxy" />
      </details>
    </>
  );
}

export function SettingsPage({ view = "settings" }: { view?: SettingsView }) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const text = useText();
  const [serverForm] = Form.useForm<{ serverUrl: string }>();
  const [mihomoForm] = Form.useForm<{ subscriptionUrl: string }>();
  const pendingServerURL = Form.useWatch("serverUrl", serverForm);
  const [serverModalOpen, setServerModalOpen] = useState(false);
  const [switching, setSwitching] = useState(false);
  const [switchError, setSwitchError] = useState<string | null>(null);
  const [serverActionPending, setServerActionPending] = useState(false);
  const host = useAppStore((state) => state.host);
  const session = useAppStore((state) => state.session);
  const themeMode = useAppStore((state) => state.themeMode);
  const locale = useAppStore((state) => state.locale);
  const portalCardSize = useAppStore((state) => state.portalCardSize);
  const setThemeMode = useAppStore((state) => state.setThemeMode);
  const setLocale = useAppStore((state) => state.setLocale);
  const setPortalCardSize = useAppStore((state) => state.setPortalCardSize);
  const setHost = useAppStore((state) => state.setHost);
  const setConnection = useAppStore((state) => state.setConnection);
  const clearSession = useAppStore((state) => state.clearSession);
  const updateQuery = useQuery({
    queryKey: ["update-status"],
    queryFn: getUpdateStatus,
    enabled: view === "settings" && Boolean(host?.app.updateSupported),
    retry: false,
  });
  const networkQuery = useQuery({
    queryKey: ["network-status"],
    queryFn: getNetworkStatus,
    enabled: view !== "settings" && (host?.app.platform === "windows" || (view === "vpn" && host?.app.platform === "darwin")),
    refetchInterval: 10_000,
    retry: false,
  });
  const mihomoQuery = useQuery({
    queryKey: ["mihomo-app-status"],
    queryFn: getMihomoAppStatus,
    enabled:
      view === "proxy" &&
      host?.app.platform === "windows" &&
      networkQuery.data?.mihomoMode === "app_subscription",
    refetchInterval: 10_000,
    retry: false,
  });
  const configureMihomoMutation = useMutation({
    mutationFn: ({ subscriptionUrl }: { subscriptionUrl: string }) =>
      configureMihomoApp(subscriptionUrl),
    onSuccess: (result) => {
      queryClient.setQueryData(["mihomo-app-status"], result);
      message.success(text.networkMihomoSaved);
    },
    onError: (error) => message.error(readableError(error, text)),
    onSettled: () => mihomoForm.resetFields(),
  });
  const selectMihomoMutation = useMutation({
    mutationFn: selectMihomoApp,
    onSuccess: (result) =>
      queryClient.setQueryData(["mihomo-app-status"], result),
    onError: (error) => message.error(readableError(error, text)),
  });
  const refreshMihomoMutation = useMutation({
    mutationFn: refreshMihomoApp,
    onSuccess: (result) =>
      queryClient.setQueryData(["mihomo-app-status"], result),
    onError: (error) => message.error(readableError(error, text)),
  });
  const clearMihomoMutation = useMutation({
    mutationFn: clearMihomoApp,
    onSuccess: (result) => {
      queryClient.setQueryData(["mihomo-app-status"], result);
      message.success(text.networkMihomoCleared);
    },
    onError: (error) => message.error(readableError(error, text)),
  });
  const updateMutation = useMutation({
    mutationFn: checkForUpdates,
    onSuccess: (result) => {
      queryClient.setQueryData(["update-status"], result);
      message.success(
        result.state === "available" && result.availableVersion
          ? `${text.updateAvailable} ${result.availableVersion}`
          : text.upToDate,
      );
    },
    onError: (error) => message.error(readableError(error, text)),
  });
  const installMutation = useMutation({
    mutationFn: installUpdate,
    onSuccess: (result) => queryClient.setQueryData(["update-status"], result),
    onError: (error) => message.error(readableError(error, text)),
  });

  const openServerModal = () => {
    serverForm.setFieldValue("serverUrl", host?.serverUrl || "");
    setSwitchError(null);
    setServerModalOpen(true);
  };
  const switchServer = async () => {
    const { serverUrl } = await serverForm.validateFields();
    let preparedConnection: ConnectionCheck | null = null;
    let sessionCleared = false;
    setSwitching(true);
    setSwitchError(null);
    try {
      const checked = await checkServer(serverUrl);
      if (checked.code === "invalid_server_url") {
        const copy = connectionMessage(checked, text);
        setSwitchError(`${copy.title}: ${copy.description}`);
        return;
      }
      if (checked.status !== "online") {
        const nextHost = await configureServer(checked.serverUrl);
        clearSession();
        queryClient.clear();
        setHost(nextHost);
        setConnection(checked);
        setServerModalOpen(false);
        navigate("/login", { replace: true });
        return;
      }
      if (checked.serverUrl === host?.serverUrl) {
        setServerModalOpen(false);
        return;
      }
      await queryClient.cancelQueries();
      const prepared = await prepareServerSwitch(
        checked.serverUrl,
        session?.accessToken,
      );
      preparedConnection = prepared.connection;
      clearSession();
      sessionCleared = true;
      queryClient.clear();
      const nextHost = await activateServerSwitch(prepared.activationToken);
      setHost(nextHost);
      setConnection(prepared.connection);
      setServerModalOpen(false);
      navigate("/login", { replace: true });
    } catch (error) {
      const activated = preparedConnection
        ? await recoverHostAfterSwitch(
            preparedConnection,
            setHost,
            setConnection,
          ).catch(() => false)
        : false;
      const errorMessage = readableError(error, text);
      if (sessionCleared) {
        if (!activated) message.error(errorMessage);
        navigate("/login", { replace: true });
      } else {
        setSwitchError(errorMessage);
      }
    } finally {
      setSwitching(false);
    }
  };

  const retryAllocation = async () => {
    setServerActionPending(true);
    try {
      const nextHost = await retryHostedAllocation();
      setHost(nextHost);
      setConnection({ status: "checking", serverUrl: nextHost.serverUrl });
      if (nextHost.hostedAllocation?.status === "resolved") {
        clearSession();
        queryClient.clear();
        navigate("/login", { replace: true });
      } else {
        message.error(text.hostedAllocationFailed);
      }
    } catch (error) {
      message.error(readableError(error, text));
    } finally {
      setServerActionPending(false);
    }
  };


  const app = host?.app;
  const updateStatus = updateQuery.data;
  const networkStatus = networkQuery.data;
  const networkSupported = app?.platform === "windows";
  const networkStatusText =
    networkStatus?.state === "connected"
      ? text.networkConnected
      : networkStatus?.state === "connecting"
        ? text.networkConnecting
        : networkStatus?.state === "degraded"
          ? text.networkDegraded
          : text.networkDisconnected;
  const networkModeText =
    networkStatus?.mode === "external_vpn_ztna"
      ? text.networkModeVPNZTNA
      : networkStatus?.mode === "internal_ztna"
        ? text.networkModeInternalZTNA
        : networkStatus?.mode === "external_direct_ztna"
          ? text.networkModeDirectZTNA
          : networkStatus?.mode === "external_vpn"
            ? text.networkModeVPN
            : "-";
  const networkMihomoText =
    networkStatus?.mihomoMode === "managed_follow"
      ? `${text.networkMihomoManaged} · ${networkStatus.mihomoProfileId} · r${networkStatus.mihomoProfileRevision}`
      : networkStatus?.mihomoMode === "app_subscription"
        ? `${text.networkMihomoApp} · ${networkStatus.mihomoProfileId} · r${networkStatus.mihomoProfileRevision}`
        : "-";
  const updateAvailable =
    updateStatus?.state === "available" && updateStatus.availableVersion;
  const updateSummary = !app?.updateSupported
    ? text.updateUnavailable
    : updateAvailable
      ? `${text.updateAvailable} ${updateStatus.availableVersion}`
      : updateStatus?.state === "up-to-date"
        ? text.upToDate
        : updateStatus?.state === "error"
          ? text.updateFailed
          : text.updateReady;
  const pageTitle = view === "vpn" ? text.vpn : view === "proxy" ? text.proxy : text.settings;
  return (
    <Page title={pageTitle}>
      {view === "settings" ? (
        <>
          <section className="settings-section">
            <h2>{text.appearance}</h2>
            <SettingRow label={text.theme}>
              <Segmented
                onChange={(value) => setThemeMode(value as ThemeMode)}
                options={[
                  { label: text.themeSystem, value: "system" },
                  { label: text.themeLight, value: "light" },
                  { label: text.themeDark, value: "dark" },
                ]}
                value={themeMode}
              />
            </SettingRow>
            <SettingRow label={text.language}>
              <Segmented
                onChange={(value) => setLocale(value as LocaleCode)}
                options={[
                  { label: "简体中文", value: "zh_CN" },
                  { label: "English", value: "en_US" },
                ]}
                value={locale}
              />
            </SettingRow>
            <SettingRow label={text.portalCardSize}>
              <Segmented
                aria-label={text.portalCardSize}
                onChange={(value) => setPortalCardSize(value as PortalCardSize)}
                options={[
                  { label: text.portalCardStandard, value: "standard" },
                  { label: text.portalCardCompact, value: "compact" },
                ]}
                value={portalCardSize}
              />
            </SettingRow>
          </section>
          <section className="settings-section">
            <h2>{text.connection}</h2>
            <SettingRow
              description={
                host?.configurationSource === "hosted" &&
                host.hostedAllocation?.status !== "resolved"
                  ? text.hostedAllocationUnassigned
                  : host?.serverUrl
              }
              label={text.currentServer}
            >
              {host?.managedByEnvironment ? (
                <Tag>{text.environmentManaged}</Tag>
              ) : (
                <Space wrap>
                  <Button onClick={openServerModal}>{text.changeServer}</Button>
                  {host?.configurationSource === "hosted" &&
                  host.hostedAllocation?.status !== "resolved" ? (
                    <Button
                      loading={serverActionPending}
                      onClick={() => void retryAllocation()}
                    >
                      {text.hostedAllocationRetry}
                    </Button>
                  ) : null}
                </Space>
              )}
            </SettingRow>
            {host?.configurationSource === "hosted" &&
            host.hostedAllocation?.status !== "resolved" ? (
              <Alert
                description={text.hostedAllocationHelp}
                showIcon
                type="warning"
              />
            ) : null}
          </section>
          <section className="settings-section"><ChannelControlsPanel /></section>
        </>
      ) : null}
      {view !== "settings" ? (
        <section className={view === "vpn" ? "network-connection-panel vpn-panel" : "settings-section"}>
          {view === "proxy" ? <h2>{pageTitle}</h2> : null}
          {!networkSupported && view === "proxy" ? (
            <Alert
              description={
                app?.platform === "darwin"
                  ? text.networkMacProxyPending
                  : text.networkWindowsOnly
              }
              showIcon
              type="info"
            />
          ) : (
            <>
              {networkQuery.isError ? (
                <Alert
                  action={<Button loading={networkQuery.isFetching} onClick={() => networkQuery.refetch()} size="small">{text.retry}</Button>}
                  description={readableError(networkQuery.error, text)}
                  showIcon
                  title={text.networkServiceUnavailable}
                  type="warning"
                />
              ) : view === "proxy" ? (
                <Descriptions
                  column={1}
                  items={[
                    {
                      key: "status",
                      label: text.networkStatus,
                      children: (
                        <Tag
                          color={
                            networkStatus?.state === "connected"
                              ? "success"
                              : networkStatus?.state === "degraded"
                                ? "error"
                                : undefined
                          }
                        >
                          {networkQuery.isPending
                            ? text.checking
                            : networkStatusText}
                        </Tag>
                      ),
                    },
                    {
                      key: "site",
                      label: text.networkSite,
                      children: networkStatus?.siteId || "-",
                    },
                    {
                      key: "space",
                      label: text.networkSpace,
                      children: networkStatus?.networkSpaceId || "-",
                    },
                    {
                      key: "gateway",
                      label: text.networkGateway,
                      children: networkStatus?.gatewayId || "-",
                    },
                    {
                      key: "mode",
                      label: text.networkMode,
                      children: networkModeText,
                    },
                    {
                      key: "resources",
                      label: text.networkResources,
                      children: networkStatus?.resourceIds?.join(", ") || "-",
                    },
                    {
                      key: "mihomo",
                      label: text.networkMihomo,
                      children: networkMihomoText,
                    },
                    ...(view === "proxy"
                      ? [
                          { key: "proxy-policy", label: text.networkMihomoPolicyVersion, children: networkStatus?.mihomoPolicyVersion || "-" },
                          { key: "proxy-coverage", label: text.networkProxyCoverage, children: text.networkProxyCoverageDescription },
                        ]
                      : []),
                    {
                      key: "valid-until",
                      label: text.networkValidUntil,
                      children: networkStatus?.validUntil || "-",
                    },
                    {
                      key: "session-valid-until",
                      label: text.networkSessionValidUntil,
                      children: networkStatus?.sessionValidUntil || "-",
                    },
                    {
                      key: "diagnostic",
                      label: text.networkDiagnostic,
                      children: networkStatus?.diagnostic || "-",
                    },
                  ]}
                  size="small"
                />
              ) : null}
              {view === "vpn" ? <ManagedVPNPanel /> : null}
              {view === "proxy" &&
              networkStatus?.mihomoMode === "app_subscription" ? (
                <div className="settings-subsection">
                  {mihomoQuery.isError ? (
                    <Alert
                      description={readableError(mihomoQuery.error, text)}
                      showIcon
                      type="warning"
                    />
                  ) : (
                    <Descriptions
                      column={1}
                      items={[
                        {
                          key: "configured",
                          label: text.networkMihomoApp,
                          children: mihomoQuery.data?.configured
                            ? text.networkMihomoConfigured
                            : text.networkMihomoNotConfigured,
                        },
                        {
                          key: "node",
                          label: text.networkMihomoNode,
                          children: mihomoQuery.data?.selectedProxy || "-",
                        },
                      ]}
                      size="small"
                    />
                  )}
                  <Form
                    form={mihomoForm}
                    layout="vertical"
                    onFinish={(input) => configureMihomoMutation.mutate(input)}
                    requiredMark={false}
                  >
                    <Form.Item
                      label={text.networkMihomoSubscription}
                      name="subscriptionUrl"
                      rules={[
                        {
                          required: true,
                          message: text.networkMihomoSubscriptionRequired,
                        },
                        {
                          pattern: /^https:\/\//,
                          message: text.networkMihomoSubscriptionRequired,
                        },
                      ]}
                    >
                      <Input.Password
                        autoCapitalize="none"
                        autoComplete="off"
                        spellCheck={false}
                      />
                    </Form.Item>
                    <Space wrap>
                      <Button
                        htmlType="submit"
                        loading={configureMihomoMutation.isPending}
                        type="primary"
                      >
                        {text.networkMihomoConfigure}
                      </Button>
                      <Select
                        aria-label={text.networkMihomoNode}
                        disabled={!mihomoQuery.data?.configured}
                        loading={
                          mihomoQuery.isPending ||
                          selectMihomoMutation.isPending
                        }
                        onChange={(value) => selectMihomoMutation.mutate(value)}
                        options={(mihomoQuery.data?.proxies || []).map(
                          (proxy) => ({ label: proxy, value: proxy }),
                        )}
                        showSearch
                        value={mihomoQuery.data?.selectedProxy}
                      />
                      <Button
                        disabled={!mihomoQuery.data?.configured}
                        loading={refreshMihomoMutation.isPending}
                        onClick={() => refreshMihomoMutation.mutate()}
                      >
                        {text.networkMihomoRefresh}
                      </Button>
                      <Button
                        danger
                        disabled={!mihomoQuery.data?.configured}
                        loading={clearMihomoMutation.isPending}
                        onClick={() => clearMihomoMutation.mutate()}
                      >
                        {text.networkMihomoClear}
                      </Button>
                    </Space>
                  </Form>
                </div>
              ) : null}
            </>
          )}
        </section>
      ) : null}
      {view === "settings" ? (
        <>
          <section className="settings-section">
            <h2>{text.about}</h2>
            <Descriptions
              column={1}
              items={[
                {
                  key: "version",
                  label: text.version,
                  children: app?.version || "-",
                },
                {
                  key: "platform",
                  label: text.platform,
                  children: app ? `${app.platform} / ${app.arch}` : "-",
                },
                {
                  key: "logs",
                  label: text.logDirectory,
                  children: app?.logDirectory || "-",
                },
                {
                  key: "updates",
                  label: text.updateStatus,
                  children: updateSummary,
                },
                {
                  key: "available-version",
                  label: text.updateVersion,
                  children: updateStatus?.availableVersion || "-",
                },
                {
                  key: "download-mode",
                  label: text.updateMethod,
                  children:
                    updateStatus?.downloadMode === "delta"
                      ? text.deltaUpdate
                      : updateStatus?.downloadMode === "full"
                        ? text.fullUpdate
                        : "-",
                },
                {
                  key: "last-checked",
                  label: text.lastChecked,
                  children: updateStatus?.lastCheckedAt || "-",
                },
              ]}
            />
            <Space wrap>
              <Button
                disabled={!app?.updateSupported || updateMutation.isPending}
                icon={<ReloadOutlined />}
                loading={updateMutation.isPending}
                onClick={() => updateMutation.mutate()}
              >
                {text.checkUpdates}
              </Button>
              {updateAvailable && updateStatus.installMode !== "disabled" ? (
                <Button
                  loading={installMutation.isPending}
                  onClick={() => {
                    if (updateStatus.installMode === "external") {
                      if (updateStatus.releaseURL) {
                        void openBrowserURL(updateStatus.releaseURL).catch(
                          (error) => message.error(readableError(error, text)),
                        );
                      }
                      return;
                    }
                    if (updateStatus.installMode === "self")
                      installMutation.mutate();
                  }}
                  type="primary"
                >
                  {updateStatus.installMode === "external"
                    ? (updateStatus.installerFormat ? text.downloadUpdateInstaller : text.openRelease)
                    : text.installUpdate}
                </Button>
              ) : null}
              <Button
                icon={<FolderOpenOutlined />}
                onClick={() =>
                  void openLogDirectory().catch((error) =>
                    message.error(readableError(error, text)),
                  )
                }
              >
                {text.openLogs}
              </Button>
              <Button disabled icon={<SyncOutlined />}>
                {text.syncConfiguration}
              </Button>
            </Space>
          </section>
          <Modal
            cancelText={text.cancel}
            confirmLoading={switching}
            destroyOnHidden
            mask={{ closable: false }}
            okText={text.changeServer}
            onCancel={() => setServerModalOpen(false)}
            onOk={() => void switchServer()}
            open={serverModalOpen}
            title={text.changeServer}
          >
            <Descriptions
              className="server-switch-addresses"
              column={1}
              items={[
                {
                  key: "current",
                  label: text.currentServer,
                  children: host?.serverUrl || "-",
                },
                {
                  key: "next",
                  label: text.newServer,
                  children: pendingServerURL || "-",
                },
              ]}
              size="small"
            />
            <Alert
              description={text.changeServerWarning}
              showIcon
              type="warning"
            />
            <Form form={serverForm} layout="vertical" requiredMark={false}>
              <Form.Item
                label={text.serverAddress}
                name="serverUrl"
                rules={[{ required: true, message: text.invalidAddress }]}
              >
                <Input
                  autoCapitalize="none"
                  autoComplete="url"
                  autoCorrect="off"
                  spellCheck={false}
                />
              </Form.Item>
            </Form>
            {switchError ? (
              <Alert showIcon title={switchError} type="error" />
            ) : null}
          </Modal>
        </>
      ) : null}
    </Page>
  );
}

export function Page({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <div className="page">
      {description ? (
        <header className="page-heading">
          <h1>{title}</h1>
          <p>{description}</p>
        </header>
      ) : (
        <h1 className="visually-hidden">{title}</h1>
      )}
      {children}
    </div>
  );
}

function SettingRow({
  label,
  description,
  children,
}: {
  label: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <div className="setting-row">
      <span>
        <strong>{label}</strong>
        {description ? <small title={description}>{description}</small> : null}
      </span>
      <div>{children}</div>
    </div>
  );
}

async function recoverHostAfterSwitch(
  attemptedConnection: ConnectionCheck,
  setHost: (host: HostState) => void,
  setConnection: (connection: ConnectionCheck) => void,
) {
  const currentHost = await getHostState();
  setHost(currentHost);
  const activated = currentHost.serverUrl === attemptedConnection.serverUrl;
  setConnection(
    activated ? attemptedConnection : await checkServer(currentHost.serverUrl),
  );
  return activated;
}

export function connectionMessage(connection: ConnectionCheck, text: Text) {
  switch (connection.status) {
    case "unconfigured":
      return {
        title: text.unconfiguredTitle,
        description: text.unconfiguredHelp,
      };
    case "checking":
      return { title: text.checking, description: connection.serverUrl };
    case "not_ready":
      return { title: text.notReadyTitle, description: text.notReadyHelp };
    case "tls_error":
      return { title: text.tlsTitle, description: text.tlsHelp };
    case "incompatible":
      return {
        title: text.incompatibleTitle,
        description: text.incompatibleHelp,
      };
    case "offline":
      return { title: text.offlineTitle, description: text.offlineHelp };
    case "online":
      return { title: text.connected, description: connection.serverUrl };
  }
}

function readableError(error: unknown, text: Text): string {
  if (error instanceof HostError || error instanceof ApiError) {
    let message = error.message;
    if (error.code === "network_error" || error.code === "host_unavailable")
      message = text.offlineHelp;
    if (error.code === "configuration_managed") message = text.managedAddress;
    return error.requestId
      ? `${message} (${text.requestId}: ${error.requestId})`
      : message;
  }
  return text.offlineHelp;
}
