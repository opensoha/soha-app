import { useMemo, useState } from 'react'
import {
  CheckOutlined,
  CloseOutlined,
  LinkOutlined,
  MessageOutlined,
  ReloadOutlined,
  SearchOutlined,
} from '@ant-design/icons'
import { Alert, App, Button, Empty, Input, Segmented, Skeleton, Space, Tag } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ApiError,
  buildWebPortalPathURL,
  decidePortalInboxItem,
  listPortalInboxItems,
} from '@/api'
import { type Text, useText } from '@/i18n'
import { openBrowserURL } from '@/native/host'
import { Page } from '@/pages'
import { useAppStore } from '@/store'
import type {
  PortalInboxCategory,
  PortalInboxCounts,
  PortalInboxDecisionAction,
  PortalInboxDecisionInput,
  PortalInboxItem,
  PortalInboxView,
} from '@/types'

const categoryOrder: readonly PortalInboxCategory[] = [
  'delivery',
  'app_hosting',
  'network_access',
  'heya',
  'ai_gateway',
]

function categoryLabel(category: PortalInboxCategory, text: Text): string {
  switch (category) {
    case 'delivery':
      return text.inboxCategoryDelivery
    case 'app_hosting':
      return text.inboxCategoryAppHosting
    case 'network_access':
      return text.inboxCategoryNetworkAccess
    case 'heya':
      return text.inboxCategoryHeya
    case 'ai_gateway':
      return text.inboxCategoryAIGateway
  }
}

function categoryCount(category: PortalInboxCategory, counts?: PortalInboxCounts): number {
  if (!counts) return 0
  switch (category) {
    case 'delivery':
      return counts.delivery
    case 'app_hosting':
      return counts.appHosting
    case 'network_access':
      return counts.networkAccess
    case 'heya':
      return counts.heya
    case 'ai_gateway':
      return counts.aiGateway
  }
}

function statusMeta(status: PortalInboxItem['status'], text: Text): { label: string; color: string } {
  switch (status) {
    case 'pending':
      return { label: text.inboxStatusPending, color: 'processing' }
    case 'approved':
      return { label: text.inboxStatusApproved, color: 'success' }
    case 'rejected':
      return { label: text.inboxStatusRejected, color: 'error' }
    case 'replied':
      return { label: text.inboxStatusReplied, color: 'cyan' }
    case 'invalidated':
      return { label: text.inboxStatusInvalidated, color: 'default' }
    case 'expired':
      return { label: text.inboxStatusExpired, color: 'warning' }
  }
}

function priorityMeta(priority: PortalInboxItem['priority'], text: Text): { label: string; color?: string } {
  switch (priority) {
    case 'urgent':
      return { label: text.inboxPriorityUrgent, color: 'error' }
    case 'high':
      return { label: text.inboxPriorityHigh, color: 'warning' }
    case 'normal':
      return { label: text.inboxPriorityNormal }
  }
}

function riskMeta(risk: NonNullable<PortalInboxItem['riskLevel']>, text: Text): { label: string; color?: string } {
  switch (risk) {
    case 'critical':
      return { label: text.inboxRiskCritical, color: 'error' }
    case 'high':
      return { label: text.inboxRiskHigh, color: 'volcano' }
    case 'medium':
      return { label: text.inboxRiskMedium, color: 'gold' }
    case 'low':
      return { label: text.inboxRiskLow, color: 'green' }
  }
}

function isValidTargetPath(path: string): boolean {
  return path.startsWith('/') && !path.startsWith('//') && !/[\\\r\n\t]/.test(path)
}

interface DraftEditor {
  itemId: string
  decision: Extract<PortalInboxDecisionAction, 'reject' | 'reply'>
  value: string
}

export function InboxPage() {
  const { message } = App.useApp()
  const text = useText()
  const queryClient = useQueryClient()
  const bootstrap = useAppStore((state) => state.bootstrap)
  const session = useAppStore((state) => state.session)
  const serverURL = useAppStore((state) => state.host?.serverUrl || '')

  const [view, setView] = useState<PortalInboxView>('actionable')
  const [category, setCategory] = useState<'' | PortalInboxCategory>('')
  const [search, setSearch] = useState('')
  const [draft, setDraft] = useState<DraftEditor | null>(null)
  const [pendingItem, setPendingItem] = useState<{ itemId: string; decision: PortalInboxDecisionAction } | null>(null)

  const canAccessPortal = Boolean(
    bootstrap?.permissionSnapshot.permissionKeys.includes('identity.portal.view'),
  )
  const currentUserId =
    bootstrap?.currentUser?.userId ||
    bootstrap?.user?.userId ||
    session?.user?.userId ||
    ''

  const queryParams = useMemo(
    () => ({
      view,
      category: category || undefined,
      query: search.trim() || undefined,
      limit: 100,
    }),
    [category, search, view],
  )

  const inbox = useQuery({
    queryKey: ['portal', 'inbox', queryParams],
    queryFn: () => listPortalInboxItems(queryParams),
    enabled: canAccessPortal,
    retry: false,
  })

  const decideMutation = useMutation({
    mutationFn: ({ itemId, input }: { itemId: string; input: PortalInboxDecisionInput }) =>
      decidePortalInboxItem(itemId, input),
    onMutate: ({ itemId, input }) => {
      setPendingItem({ itemId, decision: input.decision })
    },
    onSuccess: (_result, { input }) => {
      setDraft(null)
      void queryClient.invalidateQueries({ queryKey: ['portal', 'inbox'] })
      if (input.decision === 'approve') {
        message.success(text.inboxDecisionApproved)
      } else if (input.decision === 'reject') {
        message.success(text.inboxDecisionRejected)
      } else {
        message.success(text.inboxDecisionReplied)
      }
    },
    onError: (error) => {
      message.error(error instanceof ApiError ? error.message : text.inboxDecisionFailed)
    },
    onSettled: () => {
      setPendingItem(null)
    },
  })

  const openWebPath = (targetPath?: string) => {
    if (!serverURL) {
      message.error(text.portalLaunchFailed)
      return
    }
    try {
      const target = targetPath && isValidTargetPath(targetPath) ? targetPath : '/portal/inbox'
      const url = buildWebPortalPathURL(serverURL, target)
      void openBrowserURL(url).catch(() => message.error(text.portalLaunchFailed))
    } catch {
      message.error(text.portalLaunchFailed)
    }
  }

  const submitApprove = (item: PortalInboxItem) => {
    decideMutation.mutate({
      itemId: item.id,
      input: {
        decision: 'approve',
        ...(item.expectedDigest ? { expectedDigest: item.expectedDigest } : {}),
      },
    })
  }

  const submitDraft = (item: PortalInboxItem) => {
    if (!draft || draft.itemId !== item.id) return
    const content = draft.value.trim()
    if (draft.decision === 'reject' && item.requiresReasonOnReject && !content) {
      message.warning(text.inboxReasonRequired)
      return
    }
    if (draft.decision === 'reply' && !content) {
      message.warning(text.inboxReplyRequired)
      return
    }
    const input: PortalInboxDecisionInput =
      draft.decision === 'reply'
        ? {
            decision: 'reply',
            replyContent: content,
            ...(item.expectedDigest ? { expectedDigest: item.expectedDigest } : {}),
          }
        : {
            decision: 'reject',
            ...(content ? { reason: content } : {}),
            ...(item.expectedDigest ? { expectedDigest: item.expectedDigest } : {}),
          }
    decideMutation.mutate({ itemId: item.id, input })
  }

  if (!canAccessPortal) {
    return (
      <Page description={text.inboxDescription} title={text.inbox}>
        <Alert showIcon title={text.inboxNoAccess} type="warning" />
      </Page>
    )
  }

  const counts = inbox.data?.counts
  const items = inbox.data?.items || []
  const degradedSources = inbox.data?.degradedSources || []
  const emptyDescription =
    view === 'submitted'
      ? text.inboxEmptySubmitted
      : view === 'all'
        ? text.inboxEmptyAll
        : text.inboxEmptyActionable

  return (
    <Page description={text.inboxDescription} title={text.inbox}>
      <div className="inbox-toolbar">
        <div className="inbox-toolbar-row">
          <Input
            allowClear
            aria-label={text.inboxSearch}
            onChange={(event) => setSearch(event.target.value)}
            placeholder={text.inboxSearch}
            prefix={<SearchOutlined />}
            value={search}
          />
          <Segmented
            aria-label={text.inbox}
            onChange={(next) => {
              setDraft(null)
              setView(next as PortalInboxView)
            }}
            options={[
              {
                label: counts
                  ? `${text.inboxViewActionable} (${counts.totalActionable})`
                  : text.inboxViewActionable,
                value: 'actionable',
              },
              {
                label: counts
                  ? `${text.inboxViewSubmitted} (${counts.submittedPending})`
                  : text.inboxViewSubmitted,
                value: 'submitted',
              },
              { label: text.inboxViewAll, value: 'all' },
            ]}
            value={view}
          />
          <Space size={8}>
            <Button
              aria-label={text.inboxRefresh}
              icon={<ReloadOutlined />}
              loading={inbox.isFetching}
              onClick={() => void inbox.refetch()}
            >
              {text.inboxRefresh}
            </Button>
            <Button
              icon={<LinkOutlined />}
              onClick={() => openWebPath('/portal/inbox')}
            >
              {text.inboxOpenFullInBrowser}
            </Button>
          </Space>
        </div>

        <div className="inbox-categories" role="group" aria-label={text.category}>
          <Button
            aria-pressed={category === ''}
            onClick={() => setCategory('')}
            size="small"
            type={category === '' ? 'primary' : 'default'}
          >
            {text.inboxCategoryAll}
          </Button>
          {categoryOrder.map((key) => {
            const count = categoryCount(key, counts)
            return (
              <Button
                aria-pressed={category === key}
                key={key}
                onClick={() => setCategory(key)}
                size="small"
                type={category === key ? 'primary' : 'default'}
              >
                {categoryLabel(key, text)}
                {count > 0 ? ` (${count})` : ''}
              </Button>
            )
          })}
        </div>
      </div>

      {degradedSources.length > 0 ? (
        <Alert
          className="inbox-degraded-alert"
          description={degradedSources
            .map((source) => `${categoryLabel(source.category, text)}: ${source.reason}`)
            .join('；')}
          showIcon
          title={text.inboxDegradedWarning}
          type="warning"
        />
      ) : null}

      {inbox.isLoading ? (
        <Skeleton active paragraph={{ rows: 6 }} />
      ) : inbox.isError ? (
        <Alert
          action={
            <Button onClick={() => void inbox.refetch()} size="small">
              {text.retry}
            </Button>
          }
          description={inbox.error instanceof ApiError ? inbox.error.message : text.offlineHelp}
          showIcon
          title={text.inboxLoadFailed}
          type="error"
        />
      ) : items.length === 0 ? (
        <Empty description={emptyDescription} />
      ) : (
        <div className="inbox-list">
          {items.map((item) => {
            const status = statusMeta(item.status, text)
            const priority = priorityMeta(item.priority, text)
            const risk = item.riskLevel ? riskMeta(item.riskLevel, text) : null
            const ownRequest = Boolean(
              currentUserId && item.requesterId && item.requesterId === currentUserId,
            )
            const actionable = item.status === 'pending' && !ownRequest
            const canApprove = actionable && item.canApprove
            const canReject = actionable && item.canReject
            const canReply = actionable && Boolean(item.canReply)
            const isMutatingThis = pendingItem?.itemId === item.id
            const itemDraft = draft?.itemId === item.id ? draft : null

            return (
              <article className="inbox-card" key={item.id}>
                <div className="inbox-card-header">
                  <div className="inbox-card-tags">
                    <Tag>{categoryLabel(item.category, text)}</Tag>
                    <Tag color={status.color}>{status.label}</Tag>
                    {item.priority !== 'normal' ? (
                      <Tag color={priority.color}>{priority.label}</Tag>
                    ) : null}
                    {risk ? <Tag color={risk.color}>{risk.label}</Tag> : null}
                  </div>
                  <Button
                    icon={<LinkOutlined />}
                    onClick={() => openWebPath(item.targetPath)}
                    size="small"
                    type="link"
                  >
                    {text.inboxOpenInBrowser}
                  </Button>
                </div>

                <h2 className="inbox-card-title">{item.title}</h2>
                {item.summary ? <p className="inbox-card-summary">{item.summary}</p> : null}

                <div className="inbox-card-meta">
                  {item.requesterName || item.requesterId ? (
                    <span>
                      {text.inboxRequester}: {item.requesterName || item.requesterId}
                    </span>
                  ) : null}
                  {item.resourceName ? (
                    <span>
                      {text.inboxResource}: {item.resourceName}
                    </span>
                  ) : null}
                  {item.environmentOrScope ? (
                    <span>
                      {text.inboxScope}: {item.environmentOrScope}
                    </span>
                  ) : null}
                </div>

                {canApprove || canReject || canReply ? (
                  <div className="inbox-card-actions">
                    {itemDraft ? (
                      <div className="inbox-draft-box">
                        <Input.TextArea
                          aria-label={
                            itemDraft.decision === 'reply'
                              ? text.inboxReplyPlaceholder
                              : text.inboxReasonPlaceholder
                          }
                          autoSize={{ minRows: 2, maxRows: 4 }}
                          onChange={(event) =>
                            setDraft({ ...itemDraft, value: event.target.value })
                          }
                          placeholder={
                            itemDraft.decision === 'reply'
                              ? text.inboxReplyPlaceholder
                              : text.inboxReasonPlaceholder
                          }
                          value={itemDraft.value}
                        />
                        <Space size={8}>
                          <Button
                            danger={itemDraft.decision === 'reject'}
                            loading={isMutatingThis}
                            onClick={() => submitDraft(item)}
                            size="small"
                            type="primary"
                          >
                            {text.inboxSubmitDecision}
                          </Button>
                          <Button
                            disabled={isMutatingThis}
                            onClick={() => setDraft(null)}
                            size="small"
                          >
                            {text.cancel}
                          </Button>
                        </Space>
                      </div>
                    ) : (
                      <Space size={8} wrap>
                        {canApprove ? (
                          <Button
                            disabled={decideMutation.isPending && !isMutatingThis}
                            icon={<CheckOutlined />}
                            loading={isMutatingThis && pendingItem?.decision === 'approve'}
                            onClick={() => submitApprove(item)}
                            size="small"
                            type="primary"
                          >
                            {text.inboxApprove}
                          </Button>
                        ) : null}
                        {canReject ? (
                          <Button
                            danger
                            disabled={decideMutation.isPending}
                            icon={<CloseOutlined />}
                            onClick={() =>
                              setDraft({ itemId: item.id, decision: 'reject', value: '' })
                            }
                            size="small"
                          >
                            {text.inboxReject}
                          </Button>
                        ) : null}
                        {canReply ? (
                          <Button
                            disabled={decideMutation.isPending}
                            icon={<MessageOutlined />}
                            onClick={() =>
                              setDraft({ itemId: item.id, decision: 'reply', value: '' })
                            }
                            size="small"
                          >
                            {text.inboxReply}
                          </Button>
                        ) : null}
                      </Space>
                    )}
                  </div>
                ) : null}
              </article>
            )
          })}
        </div>
      )}
    </Page>
  )
}
