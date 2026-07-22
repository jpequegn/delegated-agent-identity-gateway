package lab

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/proxy"
)

func Call(handler http.Handler, params proxy.ToolCallParams) ([]byte, error) {
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": params.RunID, "method": "tools/call", "params": params,
	})
	if err != nil {
		return nil, fmt.Errorf("encode tool call: %w", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder.Body.Bytes(), nil
}
