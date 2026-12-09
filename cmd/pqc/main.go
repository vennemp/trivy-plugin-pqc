package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"github.com/stackArmor/trivy-plugin-pqc/internal/report"
	"github.com/stackArmor/trivy-plugin-pqc/internal/scanner"
)

var version = "0.1.0"

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// Support optional leading "scan" subcommand alias: `trivy pqc scan <image>` or `trivy pqc <image>`.
	if len(args) > 0 && args[0] == "scan" {
		args = args[1:]
	}

	fs := flag.NewFlagSet("pqc", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		inputTar           string
		daemon             bool
		platform           string
		insecure           bool
		format             string
		outputPath         string
		policyCSV          string
		catalogPath        string
		includeSystemCerts bool
		failOnRaw          string
		showVersion        bool
	)

	fs.StringVar(&inputTar, "input", "", "Read container image from local Docker or OCI tarball")
	fs.StringVar(&inputTar, "i", "", "Read container image from local Docker or OCI tarball (shorthand)")
	fs.BoolVar(&daemon, "daemon", false, "Load image from local Docker daemon")
	fs.StringVar(&platform, "platform", "linux/amd64", "Target platform for remote multi-arch images (os/arch)")
	fs.BoolVar(&insecure, "insecure", false, "Allow insecure TLS / HTTP connections to private registries")
	fs.StringVar(&format, "format", "table", "Output format: table, json, cyclonedx")
	fs.StringVar(&format, "f", "table", "Output format: table, json, cyclonedx (shorthand)")
	fs.StringVar(&outputPath, "output", "", "Write output to file path instead of stdout")
	fs.StringVar(&outputPath, "o", "", "Write output to file path instead of stdout (shorthand)")
	fs.StringVar(&policyCSV, "policy", "eo14412,cnsa20", "Comma-separated policy profiles to evaluate (eo14412,cnsa20)")
	fs.StringVar(&catalogPath, "catalog", "", "Optional YAML file overriding/extending embedded PQC capability catalog")
	fs.BoolVar(&includeSystemCerts, "include-system-certs", false, "Include individual system trust-store CAs instead of summarizing")
	fs.StringVar(&failOnRaw, "fail-on", "", "Exit with code 2 if overall verdict meets or exceeds threshold (classical-only, config-blocked, partial, unknown-opaque)")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: trivy pqc [scan] <image-ref> [flags]\n")
		fmt.Fprintf(stderr, "       pqc [scan] <image-ref> [flags]\n\n")
		fmt.Fprintf(stderr, "Agentless post-quantum cryptography (PQC) readiness and CycloneDX 1.6 CBOM scanner for container images.\n\nFlags:\n")
		fs.PrintDefaults()
	}

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"daemon":               true,
		"insecure":             true,
		"include-system-certs": true,
		"version":              true,
		"h":                    true,
		"help":                 true,
	})

	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}

	if showVersion {
		fmt.Fprintf(stdout, "trivy-plugin-pqc %s\n", version)
		return 0
	}

	var failOnThreshold model.Verdict
	if failOnRaw != "" {
		v, err := model.ParseVerdict(failOnRaw)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		failOnThreshold = v
	}

	imageRef := ""
	if fs.NArg() > 0 {
		imageRef = fs.Arg(0)
	}
	if imageRef == "" && inputTar == "" {
		fmt.Fprintln(stderr, "error: image reference or --input <tarball> is required")
		fs.Usage()
		return 1
	}

	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "table", "json", "cyclonedx":
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (valid: table, json, cyclonedx)\n", format)
		return 1
	}

	var policies []string
	for _, p := range strings.Split(policyCSV, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			policies = append(policies, p)
		}
	}

	rep, err := scanner.Scan(ctx, scanner.Options{
		Reference:          imageRef,
		InputTar:           inputTar,
		Daemon:             daemon,
		Platform:           platform,
		Insecure:           insecure,
		Policies:           policies,
		CatalogPath:        catalogPath,
		IncludeSystemCerts: includeSystemCerts,
		ScannerVersion:     version,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	outWriter := stdout
	if outputPath != "" {
		f, err := os.Create(outputPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: create output file %q: %v\n", outputPath, err)
			return 1
		}
		defer f.Close()
		outWriter = f
	}

	switch format {
	case "table":
		err = report.WriteTable(outWriter, rep)
	case "json":
		err = report.WriteJSON(outWriter, rep)
	case "cyclonedx":
		err = report.WriteCycloneDX(outWriter, rep)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: render %s report: %v\n", format, err)
		return 1
	}

	if failOnThreshold != "" && rep.OverallVerdict.MeetsOrExceeds(failOnThreshold) {
		return 2
	}
	return 0
}

// reorderFlagsBeforePositional moves flags before positional arguments so users can write
// `trivy pqc nginx:alpine --format cyclonedx` as well as `trivy pqc --format cyclonedx nginx:alpine`.
func reorderFlagsBeforePositional(args []string, boolFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			trimmed := strings.TrimLeft(arg, "-")
			if strings.Contains(trimmed, "=") {
				continue
			}
			if !boolFlags[trimmed] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}
