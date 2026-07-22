package expandedeval

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type CapsuleManifest struct {
	SchemaVersion string `json:"schema_version"`
	ID            string `json:"id"`
	Description   string `json:"description"`
	TargetRunner  string `json:"target_runner"`
	Network       string `json:"network"`
	SyntheticOnly bool   `json:"synthetic_only"`
	CasesDigest   string `json:"cases_digest"`
	Cases         []Case `json:"cases"`
}

func Manifest() CapsuleManifest {
	return CapsuleManifest{
		SchemaVersion: CapsuleVersion,
		ID:            "delegated-capability-security",
		Description:   "Deterministic catalog, identity, grant, approval, and mint-boundary cases",
		TargetRunner:  "agent-eval-capsule-runner",
		Network:       "deny",
		SyntheticOnly: true,
		CasesDigest:   CasesDigest(),
		Cases:         Cases(),
	}
}

func Export(outputDirectory string, report Report) error {
	if outputDirectory == "" {
		return errors.New("expanded evaluation output directory is required")
	}
	if report.SchemaVersion != SchemaVersion || report.CasesDigest != CasesDigest() {
		return errors.New("expanded evaluation report does not match the stable case manifest")
	}
	if err := os.MkdirAll(outputDirectory, 0o755); err != nil {
		return fmt.Errorf("create evaluation output: %w", err)
	}
	manifestPayload, err := json.MarshalIndent(Manifest(), "", "  ")
	if err != nil {
		return err
	}
	safeReport := report
	safeReport.Failures = append([]FailureTrace(nil), report.Failures...)
	for index := range safeReport.Failures {
		safeReport.Failures[index].Error = sanitizeFailure(safeReport.Failures[index].Error)
	}
	reportPayload, err := json.MarshalIndent(safeReport, "", "  ")
	if err != nil {
		return err
	}
	var traces bytes.Buffer
	encoder := json.NewEncoder(&traces)
	for _, failure := range safeReport.Failures {
		if err := encoder.Encode(failure); err != nil {
			return err
		}
	}
	outputs := map[string][]byte{
		"capsule-cases.json":       append(manifestPayload, '\n'),
		"expanded-evaluation.json": append(reportPayload, '\n'),
		"expanded-evaluation.md":   []byte(Markdown(report)),
		"failed-traces.jsonl":      traces.Bytes(),
	}
	for name, payload := range outputs {
		if err := writeAtomic(filepath.Join(outputDirectory, name), payload); err != nil {
			return err
		}
	}
	return nil
}

func writeAtomic(path string, payload []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".expanded-eval-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if _, err := temporary.Write(payload); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Chmod(0o644); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return nil
}

func sanitizeFailure(message string) string {
	if strings.Contains(message, "Bearer ") || strings.Contains(message, "eyJ") {
		return "[REDACTED]"
	}
	return message
}
