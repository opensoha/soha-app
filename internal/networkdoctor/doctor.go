package networkdoctor

import (
	"context"
	"crypto/tls"
	"net"
	"os/exec"
	"runtime"
	"time"

	"github.com/opensoha/soha-app/internal/endpointservice"
)

const (
	defaultProbeTimeout = 4 * time.Second
	maxReportCheckCount = 6
)

type CheckStatus string

const (
	CheckOK      CheckStatus = "ok"
	CheckWarning CheckStatus = "warning"
	CheckError   CheckStatus = "error"
)

type CheckItem struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Status      CheckStatus    `json:"status"`
	Code        string         `json:"code"`
	Summary     string         `json:"summary"`
	Remediation string         `json:"remediation,omitempty"`
	LatencyMs   *int64         `json:"latencyMs,omitempty"`
	Details     map[string]any `json:"details,omitempty"`
}

type DoctorReport struct {
	CheckedAt     string      `json:"checkedAt"`
	OverallStatus CheckStatus `json:"overallStatus"`
	Platform      string      `json:"platform"`
	Arch          string      `json:"arch"`
	AppVersion    string      `json:"appVersion"`
	ServerURL     string      `json:"serverUrl"`
	HostedAlias   string      `json:"hostedAlias,omitempty"`
	Checks        []CheckItem `json:"checks"`
}

type HealStepResult struct {
	Step       string `json:"step"`
	Status     string `json:"status"`
	Summary    string `json:"summary"`
	DurationMs int64  `json:"durationMs"`
}

type HealReport struct {
	HealedAt      string           `json:"healedAt"`
	OverallStatus CheckStatus      `json:"overallStatus"`
	Steps         []HealStepResult `json:"steps"`
	PostCheck     DoctorReport     `json:"postCheck"`
}

type ExportResult struct {
	ExportedAt string         `json:"exportedAt"`
	FilePath   string         `json:"filePath"`
	FileName   string         `json:"fileName"`
	Bundle     map[string]any `json:"bundle"`
}

type EnrollmentSnapshot struct {
	State               string `json:"state,omitempty"`
	Code                string `json:"code,omitempty"`
	Active              bool   `json:"active,omitempty"`
	Submitted           bool   `json:"submitted,omitempty"`
	ResumeAuthorization bool   `json:"resumeAuthorization,omitempty"`
}

type TLSProbeResult struct {
	Checked       bool          `json:"checked"`
	Version       string        `json:"version,omitempty"`
	ServerName    string        `json:"serverName,omitempty"`
	Subject       string        `json:"subject,omitempty"`
	Issuer        string        `json:"issuer,omitempty"`
	DNSNames      []string      `json:"dnsNames,omitempty"`
	ExpiresAt     time.Time     `json:"expiresAt,omitempty"`
	DaysRemaining int           `json:"daysRemaining,omitempty"`
	Duration      time.Duration `json:"-"`
}

type GatewayProbeResult struct {
	URL          string `json:"url,omitempty"`
	StatusCode   int    `json:"statusCode,omitempty"`
	HealthStatus string `json:"healthStatus,omitempty"`
	LatencyMs    int64  `json:"latencyMs,omitempty"`
}

type ComponentVerification struct {
	ManifestPath      string   `json:"manifestPath,omitempty"`
	ManifestAvailable bool     `json:"manifestAvailable"`
	WintunPath        string   `json:"wintunPath,omitempty"`
	MihomoPath        string   `json:"mihomoPath,omitempty"`
	WintunPresent     bool     `json:"wintunPresent"`
	MihomoPresent     bool     `json:"mihomoPresent"`
	WintunSHA256      string   `json:"wintunSha256,omitempty"`
	MihomoSHA256      string   `json:"mihomoSha256,omitempty"`
	WintunExpected    string   `json:"wintunExpected,omitempty"`
	MihomoExpected    string   `json:"mihomoExpected,omitempty"`
	HashVerified      bool     `json:"hashVerified"`
	Valid             bool     `json:"valid"`
	Issues            []string `json:"issues,omitempty"`
}

type Options struct {
	Platform      string
	Arch          string
	AppVersion    string
	ServerURL     string
	HostedAlias   string
	DeviceID      string
	ExecutableDir string
	DownloadDir   string
	LogDirectory  string

	Now            func() time.Time
	Interfaces     func() ([]net.Interface, error)
	InterfaceAddrs func(net.Interface) ([]net.Addr, error)
	LookupHost     func(context.Context, string) ([]string, error)

	RuntimeStatus      func(context.Context) (endpointservice.Status, error)
	AdmissionStatus    func(context.Context) (endpointservice.AdmissionStatus, error)
	InterceptionStatus func(context.Context) (endpointservice.InterceptionStatus, error)
	MihomoStatus       func(context.Context) (endpointservice.MihomoAppStatus, error)
	EnrollmentStatus   func(context.Context) (EnrollmentSnapshot, error)
	ResetInterception  func(context.Context, uint64) (endpointservice.InterceptionStatus, error)
	RefreshRuntime     func(context.Context) (string, error)
	TLSProbe           func(context.Context, string) (TLSProbeResult, error)
	GatewayProbe       func(context.Context, string) (GatewayProbeResult, error)
	VerifyComponents   func(context.Context, string, string, string) (ComponentVerification, error)
	RunCommand         func(context.Context, string, ...string) (string, error)
}

type Doctor struct {
	platform      string
	arch          string
	appVersion    string
	serverURL     string
	hostedAlias   string
	deviceID      string
	executableDir string
	downloadDir   string
	logDirectory  string

	now                func() time.Time
	interfaces         func() ([]net.Interface, error)
	interfaceAddrs     func(net.Interface) ([]net.Addr, error)
	lookupHost         func(context.Context, string) ([]string, error)
	runtimeStatus      func(context.Context) (endpointservice.Status, error)
	admissionStatus    func(context.Context) (endpointservice.AdmissionStatus, error)
	interceptionStatus func(context.Context) (endpointservice.InterceptionStatus, error)
	mihomoStatus       func(context.Context) (endpointservice.MihomoAppStatus, error)
	enrollmentStatus   func(context.Context) (EnrollmentSnapshot, error)
	resetInterception  func(context.Context, uint64) (endpointservice.InterceptionStatus, error)
	refreshRuntime     func(context.Context) (string, error)
	tlsProbe           func(context.Context, string) (TLSProbeResult, error)
	gatewayProbe       func(context.Context, string) (GatewayProbeResult, error)
	verifyComponents   func(context.Context, string, string, string) (ComponentVerification, error)
	runCommand         func(context.Context, string, ...string) (string, error)
}

func NewDoctor(options Options) *Doctor {
	platform := options.Platform
	if platform == "" {
		platform = runtime.GOOS
	}
	arch := options.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	doctor := &Doctor{
		platform:           platform,
		arch:               arch,
		appVersion:         options.AppVersion,
		serverURL:          options.ServerURL,
		hostedAlias:        options.HostedAlias,
		deviceID:           options.DeviceID,
		executableDir:      options.ExecutableDir,
		downloadDir:        options.DownloadDir,
		logDirectory:       options.LogDirectory,
		now:                options.Now,
		interfaces:         options.Interfaces,
		interfaceAddrs:     options.InterfaceAddrs,
		lookupHost:         options.LookupHost,
		runtimeStatus:      options.RuntimeStatus,
		admissionStatus:    options.AdmissionStatus,
		interceptionStatus: options.InterceptionStatus,
		mihomoStatus:       options.MihomoStatus,
		enrollmentStatus:   options.EnrollmentStatus,
		resetInterception:  options.ResetInterception,
		refreshRuntime:     options.RefreshRuntime,
		tlsProbe:           options.TLSProbe,
		gatewayProbe:       options.GatewayProbe,
		verifyComponents:   options.VerifyComponents,
		runCommand:         options.RunCommand,
	}
	if doctor.now == nil {
		doctor.now = time.Now
	}
	if doctor.interfaces == nil {
		doctor.interfaces = net.Interfaces
	}
	if doctor.interfaceAddrs == nil {
		doctor.interfaceAddrs = func(iface net.Interface) ([]net.Addr, error) { return iface.Addrs() }
	}
	if doctor.lookupHost == nil {
		doctor.lookupHost = func(ctx context.Context, host string) ([]string, error) {
			return net.DefaultResolver.LookupHost(ctx, host)
		}
	}
	if doctor.tlsProbe == nil {
		doctor.tlsProbe = defaultTLSProbe
	}
	if doctor.gatewayProbe == nil {
		doctor.gatewayProbe = defaultGatewayProbe
	}
	if doctor.verifyComponents == nil {
		doctor.verifyComponents = VerifyWindowsComponents
	}
	if doctor.runCommand == nil {
		doctor.runCommand = func(ctx context.Context, name string, args ...string) (string, error) {
			output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			return string(output), err
		}
	}
	return doctor
}

func (doctor *Doctor) Check(ctx context.Context) DoctorReport {
	if ctx == nil {
		ctx = context.Background()
	}
	checks := make([]CheckItem, 0, maxReportCheckCount)
	checks = append(checks,
		doctor.checkNIC(ctx),
		doctor.checkDNS(ctx),
		doctor.checkWintunRuntime(ctx),
		doctor.checkCertificates(ctx),
		doctor.checkGateway(ctx),
		doctor.checkCoexistence(ctx),
	)
	return DoctorReport{
		CheckedAt:     doctor.now().UTC().Format(time.RFC3339),
		OverallStatus: overallStatus(checks),
		Platform:      doctor.platform,
		Arch:          doctor.arch,
		AppVersion:    doctor.appVersion,
		ServerURL:     doctor.serverURL,
		HostedAlias:   doctor.hostedAlias,
		Checks:        checks,
	}
}

func overallStatus(checks []CheckItem) CheckStatus {
	status := CheckOK
	for _, check := range checks {
		if check.Status == CheckError {
			return CheckError
		}
		if check.Status == CheckWarning {
			status = CheckWarning
		}
	}
	return status
}

func worseStatus(left, right CheckStatus) CheckStatus {
	if statusSeverity(right) > statusSeverity(left) {
		return right
	}
	return left
}

func statusSeverity(status CheckStatus) int {
	switch status {
	case CheckError:
		return 2
	case CheckWarning:
		return 1
	default:
		return 0
	}
}

func statusFromError(err error) CheckStatus {
	if err == nil {
		return CheckOK
	}
	return CheckError
}

func latencyPointer(duration time.Duration) *int64 {
	if duration < 0 {
		duration = 0
	}
	value := duration.Milliseconds()
	return &value
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}
