import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NetworkDoctorPanel } from "@/network-doctor";
import {
  exportNetworkDoctor,
  healNetworkDoctor,
  runNetworkDoctor,
} from "@/native/host";
import { useAppStore } from "@/store";
import type {
  NetworkDoctorExportResult,
  NetworkDoctorHealReport,
  NetworkDoctorReport,
} from "@/types";

vi.mock("@/native/host", () => ({
  runNetworkDoctor: vi.fn(),
  healNetworkDoctor: vi.fn(),
  exportNetworkDoctor: vi.fn(),
}));

const report: NetworkDoctorReport = {
  checkedAt: "2026-11-30T08:00:00Z",
  overallStatus: "warning",
  platform: "darwin",
  arch: "arm64",
  appVersion: "0.2.0",
  serverUrl: "https://soha.example.com",
  checks: [
    { id: "nic", title: "Network adapters", status: "ok", code: "", summary: "2 active interfaces", details: {} },
    { id: "dns", title: "DNS resolution", status: "warning", code: "dns_fake_ip_detected", summary: "soha.example.com resolves into Fake-IP", remediation: "Bypass Fake-IP for the Soha Server domain.", latencyMs: 12 },
    { id: "wintun_runtime", title: "Tunnel and runtime", status: "ok", code: "", summary: "Soha Network Service is ready" },
    { id: "certificates", title: "Certificates", status: "ok", code: "", summary: "TLS certificate valid", latencyMs: 41 },
    { id: "gateway", title: "Gateway", status: "ok", code: "", summary: "HTTP 200", latencyMs: 18 },
    { id: "coexistence", title: "Coexistence", status: "ok", code: "", summary: "No cleanup journal" },
  ],
};

const healReport: NetworkDoctorHealReport = {
  healedAt: "2026-11-30T08:01:00Z",
  overallStatus: "ok",
  steps: [
    { step: "reset_local_interception", status: "skipped", summary: "Local proxy interception is healthy.", durationMs: 2 },
    { step: "flush_dns_cache", status: "completed", summary: "Operating system DNS cache was flushed.", durationMs: 7 },
    { step: "recover_vpn_proxy_session", status: "completed", summary: "VPN and proxy runtime refresh requested.", durationMs: 4 },
    { step: "reverify_connectivity", status: "completed", summary: "Post-heal diagnostics completed.", durationMs: 0 },
  ],
  postCheck: { ...report, overallStatus: "ok" },
};

const exportResult: NetworkDoctorExportResult = {
  exportedAt: "2026-11-30T08:02:00Z",
  filePath: "/Users/soha/Downloads/soha-network-diagnostics-20261130-080200.json",
  fileName: "soha-network-diagnostics-20261130-080200.json",
  bundle: { schemaVersion: 1, application: { name: "Soha" } },
};

let root: Root;
let container: HTMLDivElement;
let writeText: ReturnType<typeof vi.fn>;

beforeEach(() => {
  vi.resetAllMocks();
  useAppStore.setState({ locale: "zh_CN" });
  writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText },
  });
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
});

async function renderPanel() {
  await act(async () => {
    root.render(<NetworkDoctorPanel />);
  });
}

function button(label: string) {
  return Array.from(container.querySelectorAll("button")).find(
    (candidate) => candidate.getAttribute("aria-label") === label,
  ) as HTMLButtonElement | undefined;
}

describe("NetworkDoctorPanel", () => {
  it("starts empty and runs the diagnostic check", async () => {
    vi.mocked(runNetworkDoctor).mockResolvedValue(report);
    await renderPanel();
    expect(container.textContent).toContain("尚未检查");
    expect(container.textContent).toContain("点击“一键自检”开始检查本机网络状态。");

    await act(async () => button("一键自检")?.click());

    await vi.waitFor(() => expect(container.textContent).toContain("DNS 解析"));
    expect(runNetworkDoctor).toHaveBeenCalledTimes(1);
    expect(container.querySelectorAll(".network-doctor-check")).toHaveLength(6);
    expect(container.textContent).toContain("警告");
    expect(container.textContent).toContain("12 ms");
    expect(container.textContent).toContain("建议处理");
    expect(container.textContent).toContain("Bypass Fake-IP for the Soha Server domain.");
    expect(container.querySelector("section[aria-label='网络自检医生']")).not.toBeNull();
  });

  it("renders English labels when the locale is en_US", async () => {
    useAppStore.setState({ locale: "en_US" });
    await renderPanel();
    expect(container.textContent).toContain("Network Doctor");
    expect(container.textContent).toContain("Run Check");
    expect(container.textContent).toContain("Self-Heal Reset");
    expect(container.textContent).toContain("Export Redacted Diagnostics");
    expect(container.textContent).toContain("Not checked yet");
    expect(container.querySelector("section[aria-label='Network Doctor']")).not.toBeNull();
  });

  it("shows a localized error when the check fails", async () => {
    vi.mocked(runNetworkDoctor).mockRejectedValue(new Error("host unavailable"));
    await renderPanel();
    await act(async () => button("一键自检")?.click());
    await vi.waitFor(() => expect(container.textContent).toContain("网络自检未完成，请稍后重试。"));
    expect(button("一键自检")).not.toBeNull();
  });

  it("shows a loading state while checking", async () => {
    let resolveCheck: ((value: NetworkDoctorReport) => void) | undefined;
    vi.mocked(runNetworkDoctor).mockReturnValue(
      new Promise<NetworkDoctorReport>((resolve) => {
        resolveCheck = resolve;
      }),
    );
    await renderPanel();
    await act(async () => button("一键自检")?.click());
    expect(container.textContent).toContain("正在检查本机网络...");
    await act(async () => resolveCheck?.(report));
    await vi.waitFor(() => expect(container.textContent).toContain("DNS 解析"));
  });

  it("runs the self-heal reset and renders step receipts", async () => {
    vi.mocked(healNetworkDoctor).mockResolvedValue(healReport);
    await renderPanel();
    await act(async () => button("一键自愈重置")?.click());
    await vi.waitFor(() => expect(container.textContent).toContain("自愈执行回执"));
    expect(healNetworkDoctor).toHaveBeenCalledTimes(1);
    expect(container.textContent).toContain("清理 DNS 缓存");
    expect(container.textContent).toContain("已完成");
    expect(container.textContent).toContain("已跳过");
    expect(container.textContent).toContain("Operating system DNS cache was flushed.");
    expect(container.querySelectorAll(".network-doctor-heal-step")).toHaveLength(4);
    expect(button("一键自检")?.disabled).toBe(false);
  });

  it("exports redacted diagnostics and copies the JSON bundle", async () => {
    vi.mocked(exportNetworkDoctor).mockResolvedValue(exportResult);
    await renderPanel();
    await act(async () => button("导出脱敏诊断包")?.click());
    await vi.waitFor(() => expect(container.textContent).toContain("脱敏诊断包已导出"));
    expect(exportNetworkDoctor).toHaveBeenCalledWith(true);
    expect(container.textContent).toContain(exportResult.filePath);

    await act(async () => button("复制 JSON")?.click());
    await vi.waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(writeText.mock.calls[0][0]).toContain('"schemaVersion": 1');
    await vi.waitFor(() => expect(button("复制 JSON")?.textContent).toContain("已复制"));
  });

  it("reports export failures without leaking host paths", async () => {
    vi.mocked(exportNetworkDoctor).mockRejectedValue(new Error("permission denied: /Users/alice/Downloads"));
    await renderPanel();
    await act(async () => button("导出脱敏诊断包")?.click());
    await vi.waitFor(() => expect(container.textContent).toContain("诊断导出未完成，请检查下载目录后重试。"));
    expect(container.textContent).not.toContain("/Users/alice");
  });
});
