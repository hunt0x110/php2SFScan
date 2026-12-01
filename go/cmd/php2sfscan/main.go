// Command php2sfscan is the Go build of the evidence-driven PHP/WordPress scanner.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hunt0x110/php2sfscan/go/internal/model"
	"github.com/hunt0x110/php2sfscan/go/internal/report"
	"github.com/hunt0x110/php2sfscan/go/internal/scan"
	"github.com/hunt0x110/php2sfscan/go/internal/scope"
)

var vulnerableVerdicts = map[string]bool{
	"CONFIRMED_VULNERABLE": true, "LIKELY_VULNERABLE": true, "POTENTIALLY_VULNERABLE": true,
}

type repeated []string

func (r *repeated) String() string { return strings.Join(*r, ",") }

func (r *repeated) Set(value string) error {
	*r = append(*r, value)
	return nil
}

type config struct {
	targets         []string
	urls            repeated
	listFile        string
	cdnAware        bool
	menu            bool
	authorized      bool
	scopeFile       string
	allowPrivate    bool
	originIP        string
	activeProbes    bool
	probeSizeMiB    int
	yes             bool
	timeout         float64
	connectTimeout  float64
	rate            float64
	maxRequests     int
	retries         int
	threads         int
	followRedirects bool
	noFollow        bool
	insecure        bool
	forcePHP        bool
	forceWP         bool
	deepFingerprint bool
	jsonOut         bool
	output          string
	report          bool
	reportPath      string
	safeValidation  bool
	verbose         bool
	quiet           bool
	noColor         bool
	version         bool
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		if isTerminal(os.Stdin) && isTerminal(os.Stdout) {
			return menu()
		}
		printHelp(os.Stderr)
		return 2
	}

	mode := ""
	expected := 0
	remaining := []string{}
	commands := map[string]struct {
		mode     string
		expected int
	}{
		"scan-domain": {"domain", 1},
		"scan-ip":     {"ip", 1},
		"scan-both":   {"both", 2},
	}
	for _, token := range args {
		if entry, found := commands[token]; found && mode == "" {
			mode = entry.mode
			expected = entry.expected
			continue
		}
		remaining = append(remaining, token)
	}

	cfg := &config{}
	flags := flag.NewFlagSet("php2SFScan", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Var(&cfg.urls, "u", "additional target URL/host (repeatable)")
	flags.Var(&cfg.urls, "url", "additional target URL/host (repeatable)")
	flags.StringVar(&cfg.listFile, "l", "", "file with one target per line")
	flags.StringVar(&cfg.listFile, "list", "", "file with one target per line")
	flags.BoolVar(&cfg.cdnAware, "cdn-aware", false, "record explicit CDN/WAF edge observations")
	flags.BoolVar(&cfg.menu, "menu", false, "start the interactive menu")
	flags.BoolVar(&cfg.authorized, "authorized", false, "attest that you are authorized to test the targets")
	flags.StringVar(&cfg.scopeFile, "scope-file", "", "authorized scope file (hosts, *.wildcards, IPs, CIDRs)")
	flags.BoolVar(&cfg.allowPrivate, "allow-private", false, "allow loopback/private addresses (owned lab fixtures only)")
	flags.StringVar(&cfg.originIP, "origin-ip", "", "explicit owner-supplied origin IP; requires --authorized")
	flags.BoolVar(&cfg.activeProbes, "active-probes", false, "send one bounded multipart probe (requires --authorized and --yes)")
	flags.BoolVar(&cfg.activeProbes, "probe", false, "alias for --active-probes")
	flags.IntVar(&cfg.probeSizeMiB, "probe-size-mib", 1, "probe body size in MiB, 1-8")
	flags.BoolVar(&cfg.yes, "yes", false, "non-interactive confirmation for the bounded active probe")
	flags.Float64Var(&cfg.timeout, "timeout", 10, "per-request read timeout in seconds")
	flags.Float64Var(&cfg.connectTimeout, "connect-timeout", 5, "connection timeout in seconds")
	flags.Float64Var(&cfg.rate, "rate", 2, "maximum requests per second")
	flags.IntVar(&cfg.maxRequests, "max-requests", 60, "hard request budget per target")
	flags.IntVar(&cfg.retries, "retries", 1, "bounded retries for idempotent requests, 0-3")
	flags.IntVar(&cfg.threads, "threads", 1, "targets scanned concurrently, 1-16")
	flags.BoolVar(&cfg.followRedirects, "follow-redirects", true, "follow bounded same-host/same-port redirects")
	flags.BoolVar(&cfg.noFollow, "no-follow-redirects", false, "inspect only the first response")
	flags.BoolVar(&cfg.insecure, "insecure", false, "disable TLS certificate verification (lab use only)")
	flags.BoolVar(&cfg.forcePHP, "force-php", false, "run the PHP detector even without a PHP signal")
	flags.BoolVar(&cfg.forceWP, "force-wp", false, "run the WordPress detector even without a WordPress signal")
	flags.BoolVar(&cfg.forceWP, "wordpress", false, "alias for --force-wp")
	flags.BoolVar(&cfg.deepFingerprint, "deep-fingerprint", false, "merge up to two extra same-origin observations into the fingerprint")
	flags.BoolVar(&cfg.jsonOut, "json", false, "write the JSON report to stdout")
	flags.StringVar(&cfg.output, "o", "", "write the JSON report to a file ('-' for stdout)")
	flags.StringVar(&cfg.output, "output", "", "write the JSON report to a file ('-' for stdout)")
	flags.BoolVar(&cfg.report, "report", false, "save the JSON report to "+defaultReportName())
	flags.StringVar(&cfg.reportPath, "report-path", "", "custom JSON report path (implies --report)")
	flags.BoolVar(&cfg.safeValidation, "safe-validation", false, "run the additional safe validation pass automatically")
	flags.BoolVar(&cfg.verbose, "verbose", false, "include tests, signals and validation checks")
	flags.BoolVar(&cfg.quiet, "quiet", false, "suppress terminal reports")
	flags.BoolVar(&cfg.noColor, "no-color", false, "disable ANSI colour")
	flags.BoolVar(&cfg.version, "version", false, "print the version")

	flagArgs, positional := splitArgs(remaining)
	if err := flags.Parse(append(flagArgs, positional...)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if cfg.menu {
		return menu()
	}
	if cfg.version {
		fmt.Printf("php2SFScan %s (schema %s)\n", model.ToolVersion, model.SchemaVersion)
		return 0
	}

	targets := append([]string{}, flags.Args()...)
	targets = append(targets, cfg.urls...)
	if cfg.listFile != "" {
		fileTargets, err := readTargets(cfg.listFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read target list: %v\n", err)
			return 2
		}
		targets = append(targets, fileTargets...)
	}
	targets = unique(targets)
	if len(targets) == 0 {
		printHelp(os.Stderr)
		return 2
	}

	if err := validateArgs(cfg, mode); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 2
	}
	for _, target := range targets {
		if _, err := scope.NormalizeTarget(target, "https"); err != nil {
			fmt.Fprintf(os.Stderr, "Invalid target %q: %v\n", target, err)
			return 2
		}
	}
	if err := validateModes(targets, mode, expected, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 2
	}
	if !confirmActiveProbe(cfg) {
		return 2
	}
	if !cfg.quiet && !cfg.jsonOut && cfg.output != "-" {
		fmt.Println(banner(newPalette()))
	}
	if !cfg.authorized {
		fmt.Fprintln(os.Stderr,
			"Warning: no --authorized attestation supplied. Only the non-destructive default checks will run, and active probes/origin testing are refused.")
	}

	options := scan.DefaultOptions()
	options.Timeout = duration(cfg.timeout, 10)
	options.ConnectTimeout = minFloat(duration(cfg.connectTimeout, 5), options.Timeout)
	options.Rate = cfg.rate
	options.MaxRequests = cfg.maxRequests
	options.Retries = cfg.retries
	options.FollowRedirects = cfg.followRedirects && !cfg.noFollow
	options.Insecure = cfg.insecure
	options.ActiveProbes = cfg.activeProbes
	options.Authorized = cfg.authorized
	options.ProbeSizeMiB = cfg.probeSizeMiB
	options.AllowPrivate = cfg.allowPrivate
	options.OriginIP = cfg.originIP
	options.ScopeFile = cfg.scopeFile
	options.ForcePHP = cfg.forcePHP
	options.ForceWP = cfg.forceWP
	options.CDNAware = cfg.cdnAware
	options.DeepFingerprint = cfg.deepFingerprint
	options.Mode = mode
	if options.Mode == "" {
		options.Mode = "single"
	}
	options.Limiter = scope.NewLimiter(options.Rate)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handleSignals(cancel)

	reports, scanErrors := runTargets(ctx, targets, options, effectiveThreads(cfg, len(targets)))
	for _, item := range scanErrors {
		fmt.Fprintf(os.Stderr, "Scan error for %s: %s\n", item.target, item.message)
	}

	var safeSummary map[string]any
	if len(reports) > 0 && cfg.safeValidation {
		safeSummary = scan.RunSafeValidation(ctx, reports, options)
	}

	if len(reports) > 0 {
		payload := report.Envelope(reports)
		path := reportPath(cfg)
		if path != "" && path != "-" {
			if err := writeJSON(path, payload); err != nil {
				fmt.Fprintf(os.Stderr, "Cannot write JSON report: %v\n", err)
				return 2
			}
			if !cfg.quiet && !cfg.jsonOut {
				fmt.Printf("JSON report written to %s\n", path)
			}
		}
		wroteStdout := false
		if cfg.output != "" {
			if err := writeJSON(cfg.output, payload); err != nil {
				fmt.Fprintf(os.Stderr, "Cannot write JSON report: %v\n", err)
				return 2
			}
			wroteStdout = cfg.output == "-"
			if !cfg.quiet && !cfg.jsonOut && !wroteStdout {
				fmt.Printf("JSON report written to %s\n", cfg.output)
			}
		}
		if cfg.jsonOut && !wroteStdout {
			data, err := json.MarshalIndent(payload, "", "  ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Cannot encode JSON report: %v\n", err)
				return 2
			}
			fmt.Println(string(data))
			wroteStdout = true
		}
		if !cfg.quiet && !wroteStdout {
			for index, item := range reports {
				if index > 0 {
					fmt.Println()
				}
				fmt.Println(report.Terminal(item, cfg.verbose))
			}
			if safeSummary != nil {
				fmt.Printf("\nSafe validation: %s (%v result(s))\n",
					stringField(safeSummary, "status"), countResults(safeSummary))
			}
		}
	}

	return exitCode(reports, scanErrors)
}

// valueFlags are the options that consume the following argument.
var valueFlags = map[string]bool{
	"u": true, "url": true, "l": true, "list": true, "scope-file": true,
	"origin-ip": true, "probe-size-mib": true, "timeout": true,
	"connect-timeout": true, "rate": true, "max-requests": true,
	"retries": true, "threads": true, "o": true, "output": true,
	"report-path": true,
}

// splitArgs separates options from positionals so a target may appear before
// options on the command line, matching the Python build's behaviour.
func splitArgs(args []string) ([]string, []string) {
	flagArgs := []string{}
	positional := []string{}
	for index := 0; index < len(args); index++ {
		token := args[index]
		if !strings.HasPrefix(token, "-") || token == "-" {
			positional = append(positional, token)
			continue
		}
		flagArgs = append(flagArgs, token)
		name := strings.TrimLeft(token, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if valueFlags[name] && index+1 < len(args) {
			index++
			flagArgs = append(flagArgs, args[index])
		}
	}
	return flagArgs, positional
}

type scanError struct {
	target  string
	message string
}

func runTargets(ctx context.Context, targets []string, options scan.Options, threads int) ([]*model.ScanReport, []scanError) {
	reports := make([]*model.ScanReport, len(targets))
	errorsOut := []scanError{}
	if threads <= 1 || len(targets) == 1 {
		for index, target := range targets {
			scanned, err := scan.Scan(ctx, target, options)
			if err != nil {
				errorsOut = append(errorsOut, scanError{target: target, message: err.Error()})
				continue
			}
			reports[index] = scanned
		}
		return compact(reports), errorsOut
	}
	var waitGroup sync.WaitGroup
	var mutex sync.Mutex
	semaphore := make(chan struct{}, threads)
	for index, target := range targets {
		waitGroup.Add(1)
		go func(index int, target string) {
			defer waitGroup.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			scanned, err := scan.Scan(ctx, target, options)
			mutex.Lock()
			defer mutex.Unlock()
			if err != nil {
				errorsOut = append(errorsOut, scanError{target: target, message: err.Error()})
				return
			}
			reports[index] = scanned
		}(index, target)
	}
	waitGroup.Wait()
	return compact(reports), errorsOut
}

func compact(reports []*model.ScanReport) []*model.ScanReport {
	out := []*model.ScanReport{}
	for _, item := range reports {
		if item != nil {
			out = append(out, item)
		}
	}
	return out
}

func validateArgs(cfg *config, mode string) error {
	if cfg.activeProbes && !cfg.authorized {
		return errors.New("--active-probes requires --authorized")
	}
	if cfg.originIP != "" && !cfg.authorized {
		return errors.New("--origin-ip requires --authorized")
	}
	if cfg.probeSizeMiB < 1 || cfg.probeSizeMiB > 8 {
		return errors.New("--probe-size-mib must be between 1 and 8")
	}
	if cfg.threads < 1 || cfg.threads > 16 {
		return errors.New("--threads must be between 1 and 16")
	}
	if cfg.maxRequests < 1 || cfg.maxRequests > 10000 {
		return errors.New("--max-requests must be between 1 and 10000")
	}
	if cfg.retries < 0 || cfg.retries > 3 {
		return errors.New("--retries must be between 0 and 3")
	}
	if cfg.timeout <= 0 {
		return errors.New("--timeout must be a finite positive number")
	}
	if cfg.connectTimeout <= 0 {
		return errors.New("--connect-timeout must be a finite positive number")
	}
	if cfg.rate <= 0 {
		return errors.New("--rate must be a finite positive number")
	}
	if mode == "ip" && cfg.cdnAware {
		return errors.New("--cdn-aware is only supported for domain scans")
	}
	if mode == "both" && cfg.cdnAware {
		return errors.New("--cdn-aware accepts a single domain target; run the domain and IP scans separately")
	}
	return nil
}

func validateModes(targets []string, mode string, expected int, cfg *config) error {
	kind := func(target string) string {
		normalized, err := scope.NormalizeTarget(target, "https")
		if err != nil {
			return "unknown"
		}
		parsed, _ := parseHost(normalized)
		return scope.InferTargetKind(parsed)
	}
	switch mode {
	case "domain":
		for _, target := range targets {
			if kind(target) != "domain" {
				return fmt.Errorf("scan-domain requires hostnames, not IP literals: %q", target)
			}
		}
	case "ip":
		for _, target := range targets {
			if kind(target) != "ip" {
				return fmt.Errorf("scan-ip requires IP literals, not hostnames: %q", target)
			}
		}
	case "both":
		if len(targets) != expected {
			return errors.New("scan-both requires exactly one <domain> and one <ip> target")
		}
		if kind(targets[0]) != "domain" {
			return errors.New("scan-both expects the domain as its first target")
		}
		if kind(targets[1]) != "ip" {
			return errors.New("scan-both expects the IP as its second target")
		}
	}
	if cfg.cdnAware {
		for _, target := range targets {
			if kind(target) != "domain" {
				return errors.New("--cdn-aware requires a domain target")
			}
		}
	}
	return nil
}

func parseHost(normalized string) (string, error) {
	parsed, err := urlParse(normalized)
	if err != nil {
		return "", err
	}
	return parsed, nil
}

func urlParse(value string) (string, error) {
	rest := value
	if index := strings.Index(rest, "://"); index >= 0 {
		rest = rest[index+3:]
	}
	if index := strings.IndexAny(rest, "/?#"); index >= 0 {
		rest = rest[:index]
	}
	host := rest
	if index := strings.LastIndex(rest, ":"); index >= 0 && !strings.Contains(rest[index:], "]") {
		host = rest[:index]
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", errors.New("empty host")
	}
	return host, nil
}

func confirmActiveProbe(cfg *config) bool {
	if !cfg.activeProbes || cfg.yes {
		return true
	}
	if !isTerminal(os.Stdin) {
		fmt.Fprintln(os.Stderr,
			"Refusing the active probe: non-interactive session without --yes. The probe can exhaust worker memory and must be explicitly confirmed.")
		return false
	}
	fmt.Fprintf(os.Stderr,
		"The active probe sends ONE bounded multipart request (%d MiB) that may exhaust a PHP worker's memory.\n"+
			"Run it only against a system you own or are explicitly authorized to test.\n", cfg.probeSizeMiB)
	fmt.Fprint(os.Stderr, "Type 'yes' to continue: ")
	reader := bufio.NewReader(os.Stdin)
	answer, _ := reader.ReadString('\n')
	if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
		fmt.Fprintln(os.Stderr, "Active probe not confirmed; aborting.")
		return false
	}
	return true
}

func menu() int {
	pal := newPalette()
	fmt.Println(banner(pal))
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println(menuPanel(pal))
		fmt.Print(consolePrompt(pal))
		choice, err := reader.ReadString('\n')
		if err != nil {
			fmt.Println("Good bye hunter")
			return 0
		}
		choice = strings.TrimSpace(strings.ToLower(choice))
		if choice == "6" || choice == "q" || choice == "quit" || choice == "exit" {
			fmt.Println("Good bye hunter")
			return 0
		}
		if choice == "5" {
			fmt.Println(renderConfig())
			continue
		}
		if choice != "1" && choice != "2" && choice != "3" && choice != "4" {
			fmt.Println("  Invalid choice. Enter 1-6.")
			continue
		}
		mode := map[string]string{"1": "domain", "2": "ip", "3": "both", "4": "domain"}[choice]
		cdnAware := choice == "4"
		targets := []string{}
		if mode == "both" {
			fmt.Print("  Authorized domain: ")
			domain, _ := reader.ReadString('\n')
			fmt.Print("  Authorized IP address: ")
			address, _ := reader.ReadString('\n')
			for _, value := range []string{domain, address} {
				if trimmed := strings.TrimSpace(value); trimmed != "" {
					targets = append(targets, trimmed)
				}
			}
		} else {
			label := "Authorized domain"
			if mode == "ip" {
				label = "Authorized IP address"
			}
			fmt.Printf("  %s: ", label)
			value, _ := reader.ReadString('\n')
			if trimmed := strings.TrimSpace(value); trimmed != "" {
				targets = append(targets, trimmed)
			}
		}
		if len(targets) == 0 {
			fmt.Println("  No target supplied; returning to the menu.")
			continue
		}
		fmt.Println("  Only test systems you own or have written authorization to assess. The default scan is non-destructive.")
		fmt.Print("  Confirm authorization for this target? [y/N]: ")
		answer, _ := reader.ReadString('\n')
		answer = strings.TrimSpace(strings.ToLower(answer))
		if answer != "y" && answer != "yes" {
			fmt.Println("  Authorization was not confirmed; scan not started.")
			continue
		}
		options := scan.DefaultOptions()
		options.Authorized = true
		options.CDNAware = cdnAware
		options.Mode = mode
		ctx := context.Background()
		reports, scanErrors := runTargets(ctx, targets, options, 1)
		for _, item := range scanErrors {
			fmt.Printf("  Scan error for %s: %s\n", item.target, item.message)
		}
		if len(reports) == 0 {
			fmt.Println("  No scan report was produced.")
			continue
		}
		for index, item := range reports {
			if index > 0 {
				fmt.Println()
			}
			fmt.Println(report.Terminal(item, false))
		}
		stamp := time.Now().UTC().Format("20060102T150405.000000Z")
		path := filepath.Join("reports", "php2SFScan-"+stamp+".json")
		if err := writeJSON(path, report.Envelope(reports)); err != nil {
			fmt.Printf("  Cannot save JSON report: %v\n", err)
		} else {
			fmt.Printf("  JSON report saved to %s\n", path)
		}
		fmt.Println()
	}
}

func renderConfig() string {
	options := scan.DefaultOptions()
	return fmt.Sprintf(`  timeouts: connect=%s read=%s
  retries: %d   rate: %.2f req/s   threads: 1
  request budget: %d per target
  detection modules: PHP CVE-2026-109618, PHP CVE-2026-109619, WordPress CVE-2026-64638
  active probe: disabled (opt-in, requires authorization)
  CDN-aware: per-scan option
  reporting: terminal + JSON(undefined)
  scope: per-scan option
  origin: explicit --origin-ip only, never discovered`,
		options.ConnectTimeout, options.Timeout, options.Retries, options.Rate, options.MaxRequests)
}

func reportPath(cfg *config) string {
	if cfg.reportPath != "" {
		return cfg.reportPath
	}
	if cfg.report {
		return defaultReportName()
	}
	return ""
}

func defaultReportName() string { return "php2SFScan-report.json" }

func writeJSON(path string, payload any) error {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if path == "-" {
		fmt.Println(string(data))
		return nil
	}
	parent := filepath.Dir(path)
	if parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func exitCode(reports []*model.ScanReport, scanErrors []scanError) int {
	if len(scanErrors) > 0 {
		return 2
	}
	for _, item := range reports {
		for _, finding := range item.Findings {
			if vulnerableVerdicts[finding.Verdict] {
				return 1
			}
		}
	}
	return 0
}

func readTargets(path string) ([]string, error) {
	handle, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	out := []string{}
	scanner := bufio.NewScanner(handle)
	for scanner.Scan() {
		line := scanner.Text()
		if index := strings.Index(line, "#"); index >= 0 {
			line = line[:index]
		}
		if value := strings.TrimSpace(line); value != "" {
			out = append(out, value)
		}
	}
	return out, scanner.Err()
}

func unique(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		if seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func effectiveThreads(cfg *config, targets int) int {
	if cfg.threads > targets {
		return targets
	}
	return cfg.threads
}

func duration(seconds float64, fallback float64) time.Duration {
	if seconds <= 0 {
		seconds = fallback
	}
	return time.Duration(seconds * float64(time.Second))
}

func minFloat(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func stringField(item map[string]any, key string) string {
	if value, ok := item[key].(string); ok {
		return value
	}
	return ""
}

func countResults(item map[string]any) int {
	if values, ok := item["results"].([]any); ok {
		return len(values)
	}
	return 0
}

func printHelp(file *os.File) {
	fmt.Fprint(file, `Usage: php2SFScan [scan-domain|scan-ip|scan-both] <target> [options]

Commands:
  scan-domain <host>       scan a hostname
  scan-ip <ip>             scan an IP literal
  scan-both <host> <ip>    scan a domain and an IP as two authorized targets

Safety:
  --authorized             attest that you may test the target
  --scope-file FILE        authorized scope (hosts, *.wildcards, IPs, CIDRs)
  --allow-private          permit loopback/private targets (owned labs only)
  --origin-ip IP           explicit owner-supplied origin; never discovered
  --active-probes          opt-in bounded multipart probe (requires --authorized and --yes)

Network: --timeout --connect-timeout --rate --max-requests --retries --threads
         --follow-redirects / --no-follow-redirects --insecure
Detection: --force-php --force-wp --deep-fingerprint
Output: --json -o FILE --report --report-path FILE --safe-validation --verbose --quiet

Only test systems you own or are authorized to assess. NOT_DETECTED is not proof of safety.
`)
}

func handleSignals(cancel context.CancelFunc) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		fmt.Fprintln(os.Stderr, "Scan cancelled.")
		cancel()
	}()
}

var _ = strconv.Itoa
