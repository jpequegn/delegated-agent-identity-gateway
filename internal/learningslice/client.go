package learningslice

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
)

func Invoke(handler http.Handler, params CallParams) ([]byte, error) {
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "capabilities/call", "params": params,
	})
	if err != nil {
		return nil, err
	}
	request := httptest.NewRequest(http.MethodPost, CallPath, bytes.NewReader(payload))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		return nil, errors.New(recorder.Body.String())
	}
	return recorder.Body.Bytes(), nil
}
