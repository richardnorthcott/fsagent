package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func callMCPForTest(contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "https://agent.example/mcp", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	recorder := httptest.NewRecorder()
	handleMCP(recorder, req)
	return recorder
}

func TestMCPRequiresJSONContentTypeAndStrictEnvelope(t *testing.T) {
	if got := callMCPForTest("text/plain", "`{}`").Code; got != http.StatusUnsupportedMediaType {
		t.Fatalf("content-type status=%d", got)
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","unknown":true}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"} {}`,
		`{"jsonrpc":"1.0","id":1,"method":"tools/list"}`,
	} {
		recorder := callMCPForTest("application/json; charset=utf-8", body)
		if !strings.Contains(recorder.Body.String(), `"code":-32700`) {
			t.Fatalf("unsafe envelope accepted: %s => %s", body, recorder.Body.String())
		}
	}
}

func TestMCPRejectsUnknownParamsAndArguments(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_metrics","arguments":{},"unknown":true}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_metrics","arguments":{"unknown":true}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_logs","arguments":{"source":"os","unknown":true}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_logs","arguments":{"source":"os\ninjected"}}}`,
	} {
		recorder := callMCPForTest("application/json", body)
		if !strings.Contains(recorder.Body.String(), `"code":-32602`) {
			t.Fatalf("unsafe params accepted: %s => %s", body, recorder.Body.String())
		}
	}
}
