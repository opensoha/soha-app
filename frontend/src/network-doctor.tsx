import { useMemo, useState } from "react";
import {
  CheckCircleFilled,
  CloseCircleFilled,
  CopyOutlined,
  DownloadOutlined,
  ExclamationCircleFilled,
  ReloadOutlined,
  ToolOutlined,
} from "@ant-design/icons";
import { Alert, Button, Space, Tag } from "antd";
import { type Text, useText } from "@/i18n";
import {
  exportNetworkDoctor,
  healNetworkDoctor,
  runNetworkDoctor,
} from "@/native/host";
import type {
  NetworkDoctorCheck,
  NetworkDoctorExportResult,
  NetworkDoctorHealReport,
  NetworkDoctorReport,
  NetworkDoctorStatus,
} from "@/types";

const checkTitleKeys: Record<string, keyof Text> = {
  nic: "networkDoctorCheckNic",
  dns: "networkDoctorCheckDns",
  wintun_runtime: "networkDoctorCheckWintun",
  certificates: "networkDoctorCheckCertificates",
  gateway: "networkDoctorCheckGateway",
  coexistence: "networkDoctorCheckCoexistence",
};

const stepTitleKeys: Record<string, keyof Text> = {
  reset_local_interception: "networkDoctorHealStepReset",
  flush_dns_cache: "networkDoctorHealStepFlushDNS",
  recover_vpn_proxy_session: "networkDoctorHealStepRecover",
  reverify_connectivity: "networkDoctorHealStepReverify",
};

function statusLabel(status: NetworkDoctorStatus, text: Text) {
  switch (status) {
    case "ok":
      return text.networkDoctorStatusOk;
    case "warning":
      return text.networkDoctorStatusWarning;
    default:
      return text.networkDoctorStatusError;
  }
}

function statusColor(status: NetworkDoctorStatus | undefined) {
  if (status === "ok") return "success";
  if (status === "warning") return "warning";
  if (status === "error") return "error";
  return "default";
}

function StatusIcon({ status }: { status: NetworkDoctorStatus }) {
  if (status === "ok") return <CheckCircleFilled aria-hidden />;
  if (status === "warning") return <ExclamationCircleFilled aria-hidden />;
  return <CloseCircleFilled aria-hidden />;
}

function checkTitle(check: NetworkDoctorCheck, text: Text) {
  const key = checkTitleKeys[check.id];
  return key ? text[key] : check.title;
}

function stepTitle(step: string, text: Text) {
  const key = stepTitleKeys[step];
  return key ? text[key] : step;
}

function stepStatusLabel(status: string, text: Text) {
  if (status === "completed") return text.networkDoctorStepCompleted;
  if (status === "skipped") return text.networkDoctorStepSkipped;
  return text.networkDoctorStepFailed;
}

function stepColor(status: string) {
  if (status === "completed") return "success";
  if (status === "skipped") return "default";
  return "error";
}

function checkedAtLabel(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function NetworkDoctorPanel({ className }: { className?: string }) {
  const text = useText();
  const [report, setReport] = useState<NetworkDoctorReport | null>(null);
  const [heal, setHeal] = useState<NetworkDoctorHealReport | null>(null);
  const [exportResult, setExportResult] = useState<NetworkDoctorExportResult | null>(null);
  const [checking, setChecking] = useState(false);
  const [healing, setHealing] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const busy = checking || healing || exporting;

  const checkList = useMemo(() => report?.checks ?? [], [report]);

  const runCheck = async () => {
    setError(null);
    setChecking(true);
    try {
      const next = await runNetworkDoctor();
      setReport(next);
      setHeal(null);
    } catch {
      setError(text.networkDoctorError);
    } finally {
      setChecking(false);
    }
  };

  const runHeal = async () => {
    setError(null);
    setHealing(true);
    try {
      const next = await healNetworkDoctor();
      setHeal(next);
      setReport(next.postCheck);
    } catch {
      setError(text.networkDoctorHealError);
    } finally {
      setHealing(false);
    }
  };

  const runExport = async () => {
    setError(null);
    setCopied(false);
    setExporting(true);
    try {
      setExportResult(await exportNetworkDoctor(true));
    } catch {
      setError(text.networkDoctorExportError);
    } finally {
      setExporting(false);
    }
  };

  const copyJSON = async () => {
    if (!exportResult) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(exportResult.bundle, null, 2));
      setCopied(true);
      setError(null);
    } catch {
      setCopied(false);
      setError(text.networkDoctorCopyFailed);
    }
  };

  const overall = report?.overallStatus;
  const loadingLabel = checking
    ? text.networkDoctorLoading
    : healing
      ? text.networkDoctorHealing
      : exporting
        ? text.networkDoctorExporting
        : null;

  return (
    <section className={`network-doctor${className ? ` ${className}` : ""}`} aria-label={text.networkDoctorTitle}>
      <header className="network-doctor-header">
        <div className="network-doctor-heading">
          <div className="network-doctor-title-row">
            <h2>{text.networkDoctorTitle}</h2>
            <span role="status" aria-live="polite">
              <Tag
                color={statusColor(overall)}
                icon={overall ? <StatusIcon status={overall} /> : undefined}
                aria-label={`${text.networkDoctorOverallPrefix}: ${overall ? statusLabel(overall, text) : text.networkDoctorNotChecked}`}
              >
                {overall ? statusLabel(overall, text) : text.networkDoctorNotChecked}
              </Tag>
            </span>
          </div>
          <p className="network-doctor-subtitle">{text.networkDoctorSubtitle}</p>
        </div>
        <Space wrap className="network-doctor-actions">
          <Button
            type="primary"
            icon={<ReloadOutlined />}
            loading={checking}
            disabled={!checking && busy}
            onClick={runCheck}
            aria-label={text.networkDoctorRun}
          >
            {text.networkDoctorRun}
          </Button>
          <Button
            icon={<ToolOutlined />}
            loading={healing}
            disabled={!healing && busy}
            onClick={runHeal}
            aria-label={text.networkDoctorHeal}
          >
            {text.networkDoctorHeal}
          </Button>
          <Button
            icon={<DownloadOutlined />}
            loading={exporting}
            disabled={!exporting && busy}
            onClick={runExport}
            aria-label={text.networkDoctorExport}
          >
            {text.networkDoctorExport}
          </Button>
        </Space>
      </header>

      {error ? <Alert type="error" showIcon role="alert" title={error} /> : null}
      {loadingLabel ? (
        <p className="network-doctor-loading" role="status" aria-live="polite">
          {loadingLabel}
        </p>
      ) : null}

      {report ? (
        <div className="network-doctor-meta">
          <span>
            {text.networkDoctorCheckedAt}: {checkedAtLabel(report.checkedAt)}
          </span>
          <span>
            {text.networkDoctorPlatformMeta}: {report.platform}/{report.arch}
          </span>
          <span>
            {text.networkDoctorServerMeta}: {report.serverUrl || "-"}
          </span>
          <span>
            {text.networkDoctorAppVersionMeta}: {report.appVersion || "-"}
          </span>
        </div>
      ) : null}

      {checkList.length > 0 ? (
        <ul className="network-doctor-checks" aria-label={text.networkDoctorChecks}>
          {checkList.map((check) => (
            <li
              key={check.id}
              className={`network-doctor-check network-doctor-check-${check.status}`}
            >
              <div className="network-doctor-check-head">
                <span className="network-doctor-check-title">
                  <StatusIcon status={check.status} />
                  {checkTitle(check, text)}
                </span>
                <span className="network-doctor-check-tags">
                  {typeof check.latencyMs === "number" ? (
                    <span className="network-doctor-latency">
                      {text.networkDoctorLatency} {check.latencyMs} ms
                    </span>
                  ) : null}
                  <Tag color={statusColor(check.status)}>{statusLabel(check.status, text)}</Tag>
                </span>
              </div>
              <p className="network-doctor-summary">{check.summary}</p>
              {check.status !== "ok" && check.remediation ? (
                <p className="network-doctor-remediation" role="note">
                  <strong>{text.networkDoctorRemediation}:</strong> {check.remediation}
                </p>
              ) : null}
              {check.code ? <span className="network-doctor-code">{check.code}</span> : null}
            </li>
          ))}
        </ul>
      ) : !busy ? (
        <p className="network-doctor-empty">{text.networkDoctorEmpty}</p>
      ) : null}

      {heal ? (
        <section className="network-doctor-heal" aria-label={text.networkDoctorHealReceipt}>
          <h3>
            {text.networkDoctorHealReceipt}
            <Tag color={statusColor(heal.overallStatus)}>{statusLabel(heal.overallStatus, text)}</Tag>
          </h3>
          <ol>
            {heal.steps.map((step, index) => (
              <li key={`${step.step}-${index}`} className="network-doctor-heal-step">
                <div className="network-doctor-heal-step-head">
                  <span>{stepTitle(step.step, text)}</span>
                  <span>{step.durationMs} ms</span>
                  <Tag color={stepColor(step.status)}>{stepStatusLabel(step.status, text)}</Tag>
                </div>
                <p>{step.summary}</p>
              </li>
            ))}
          </ol>
        </section>
      ) : null}

      {exportResult ? (
        <section className="network-doctor-export" aria-label={text.networkDoctorExportResult} role="status">
          <h3>{text.networkDoctorExportResult}</h3>
          <p>
            <span>{text.networkDoctorFilePath}: </span>
            <code>{exportResult.filePath || exportResult.fileName || "-"}</code>
          </p>
          <Space wrap>
            <Button
              size="small"
              icon={<CopyOutlined />}
              onClick={copyJSON}
              aria-label={text.networkDoctorCopyJSON}
            >
              {copied ? text.networkDoctorCopied : text.networkDoctorCopyJSON}
            </Button>
          </Space>
        </section>
      ) : null}
    </section>
  );
}
