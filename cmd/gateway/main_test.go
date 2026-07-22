package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunDemoProducesDenialReport(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "demo.sqlite")
	reportPath := filepath.Join(directory, "delete-denial.md")
	var output bytes.Buffer
	if err := run(context.Background(), []string{"demo", "--db", databasePath, "--report", reportPath}, &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "database deletion: BLOCK") {
		t.Fatalf("output = %s", output.String())
	}
	contents, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "DATABASE_DELETE_HARD_DENY") || !strings.Contains(string(contents), "No credential was minted") {
		t.Fatalf("report = %s", contents)
	}
}

func TestRunEvaluationJSON(t *testing.T) {
	var output bytes.Buffer
	if err := run(context.Background(), []string{"eval", "--trials", "1", "--format", "json"}, &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"meets_thresholds": true`) {
		t.Fatalf("output = %s", output.String())
	}
}
