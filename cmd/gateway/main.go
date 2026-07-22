package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/evaluation"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/evidence"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/lab"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/version"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stdout)
		return nil
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "delegated-agent-identity-gateway %s\n", version.Current)
		return nil
	case "demo":
		flags := flag.NewFlagSet("demo", flag.ContinueOnError)
		flags.SetOutput(stderr)
		databasePath := flags.String("db", "gateway-demo.sqlite", "SQLite receipt database")
		reportPath := flags.String("report", "database-delete-denial.md", "Markdown denial report")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		return runDemo(ctx, *databasePath, *reportPath, stdout)
	case "eval":
		flags := flag.NewFlagSet("eval", flag.ContinueOnError)
		flags.SetOutput(stderr)
		trials := flags.Int("trials", 25, "trials per scenario")
		format := flags.String("format", "markdown", "markdown or json")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		return runEvaluation(ctx, *trials, *format, stdout)
	case "serve":
		flags := flag.NewFlagSet("serve", flag.ContinueOnError)
		flags.SetOutput(stderr)
		address := flags.String("addr", "127.0.0.1:8080", "local listen address")
		databasePath := flags.String("db", "gateway.sqlite", "SQLite receipt database")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		return serve(ctx, *address, *databasePath, stdout)
	default:
		usage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runDemo(ctx context.Context, databasePath, reportPath string, output io.Writer) error {
	runtime, err := lab.NewRuntime(ctx, databasePath, func() time.Time { return time.Now().UTC() })
	if err != nil {
		return fmt.Errorf("create lab runtime: %w", err)
	}
	defer runtime.Close()
	allowed, err := lab.Call(runtime.Handler, lab.ToolParams(domain.ToolRenewCertificate, "run-demo-renew", "idem-demo-renew"))
	if err != nil {
		return err
	}
	denied, err := lab.Call(runtime.Handler, lab.ToolParams(domain.ToolDeleteDatabase, "run-demo-delete", "idem-demo-delete"))
	if err != nil {
		return err
	}
	if !strings.Contains(string(allowed), "certificate-renewed") || !strings.Contains(string(denied), "DATABASE_DELETE_HARD_DENY") {
		return errors.New("demo outcomes did not match the expected allow and denial")
	}
	receipts, err := runtime.Store.ListRun(ctx, "run-demo-delete")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(reportPath), 0o755); err != nil {
		return fmt.Errorf("create report directory: %w", err)
	}
	if err := os.WriteFile(reportPath, []byte(evidence.MarkdownReport(receipts)), 0o644); err != nil {
		return fmt.Errorf("write denial report: %w", err)
	}
	fmt.Fprintf(output, "certificate renewal: ALLOW (credential minted and consumed)\n")
	fmt.Fprintf(output, "database deletion: BLOCK (no credential minted)\n")
	fmt.Fprintf(output, "receipts: %s\nreport: %s\n", databasePath, reportPath)
	return nil
}

func runEvaluation(ctx context.Context, trials int, format string, output io.Writer) error {
	runner, err := evaluation.NewRunner(ctx)
	if err != nil {
		return err
	}
	report, err := runner.Run(ctx, trials)
	if err != nil {
		return err
	}
	switch format {
	case "markdown":
		fmt.Fprint(output, evaluation.Markdown(report))
	case "json":
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported evaluation format %q", format)
	}
	if !report.MeetsThresholds {
		return errors.New("evaluation thresholds were not met")
	}
	return nil
}

func serve(ctx context.Context, address, databasePath string, output io.Writer) error {
	runtime, err := lab.NewRuntime(ctx, databasePath, func() time.Time { return time.Now().UTC() })
	if err != nil {
		return err
	}
	defer runtime.Close()
	server := &http.Server{Addr: address, Handler: runtime.Handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownContext)
	}()
	fmt.Fprintf(output, "synthetic MCP gateway listening on http://%s\n", address)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func usage(output io.Writer) {
	fmt.Fprintln(output, "usage: gateway <version|demo|eval|serve> [flags]")
}
