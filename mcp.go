package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
)

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func handleMCP(w http.ResponseWriter, r *http.Request) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req rpcReq
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || decodeHasTrailingValue(decoder) || req.JSONRPC != "2.0" || len(req.Method) > 128 {
		rpcErr(w, nil, -32700, "parse error")
		return
	}
	switch req.Method {
	case "initialize":
		rpcOK(w, req.ID, map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "fsagent", "version": version},
		})
	case "tools/list":
		rpcOK(w, req.ID, map[string]any{"tools": readOnlyTools()})
	case "tools/call":
		mcpCall(w, req)
	default:
		rpcErr(w, req.ID, -32601, "method not found")
	}
}

func readOnlyTools() []map[string]any {
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []map[string]any{
		{"name": "get_metrics", "description": "Read current host metrics", "inputSchema": empty},
		{"name": "service_status", "description": "Read detected service status", "inputSchema": empty},
		{"name": "security_audit", "description": "Run a read-only security audit", "inputSchema": empty},
		{"name": "read_logs", "description": "Read a constrained log source", "inputSchema": map[string]any{
			"type": "object", "properties": map[string]any{
				"source": map[string]any{"type": "string"},
				"lines":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000},
			}, "required": []string{"source"},
		}},
	}
}

func mcpCall(w http.ResponseWriter, req rpcReq) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if decodeStrictJSON(req.Params, &p) != nil || len(p.Name) > 128 {
		rpcErr(w, req.ID, -32602, "invalid params")
		return
	}
	var result any
	switch p.Name {
	case "get_metrics":
		if !validEmptyArguments(p.Arguments) {
			rpcErr(w, req.ID, -32602, "arguments must be an empty object")
			return
		}
		result = collectMetrics()
	case "service_status":
		if !validEmptyArguments(p.Arguments) {
			rpcErr(w, req.ID, -32602, "arguments must be an empty object")
			return
		}
		result = collectMetrics().Services
	case "security_audit":
		if !validEmptyArguments(p.Arguments) {
			rpcErr(w, req.ID, -32602, "arguments must be an empty object")
			return
		}
		result = runAudit()
	case "read_logs":
		var args struct {
			Source string `json:"source"`
			Lines  int    `json:"lines"`
		}
		if decodeStrictJSON(p.Arguments, &args) != nil || args.Source == "" || len(args.Source) > 256 || strings.ContainsAny(args.Source, "\x00\r\n") {
			rpcErr(w, req.ID, -32602, "source is required")
			return
		}
		if args.Lines <= 0 {
			args.Lines = 100
		}
		if args.Lines > 1000 {
			args.Lines = 1000
		}
		result = readLog(args.Source, args.Lines)
	default:
		rpcErr(w, req.ID, -32602, "unknown tool")
		return
	}
	rpcOK(w, req.ID, map[string]any{"content": []map[string]any{
		{"type": "text", "text": jsonText(result)},
	}})
}

func decodeStrictJSON(data []byte, value any) error {
	if len(data) == 0 {
		return io.ErrUnexpectedEOF
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decodeHasTrailingValue(decoder) {
		return fmt.Errorf("trailing JSON value")
	}
	return nil
}

func decodeHasTrailingValue(decoder *json.Decoder) bool {
	var trailing any
	return decoder.Decode(&trailing) != io.EOF
}

func validEmptyArguments(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var args map[string]json.RawMessage
	return decodeStrictJSON(trimmed, &args) == nil && len(args) == 0
}

func jsonText(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	b, _ := json.MarshalIndent(value, "", "  ")
	return string(b)
}

func rpcOK(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": rawOrNull(id), "result": result})
}
func rpcErr(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": rawOrNull(id), "error": map[string]any{"code": code, "message": message}})
}
func rawOrNull(id json.RawMessage) any {
	if len(id) == 0 {
		return nil
	}
	var value any
	if json.Unmarshal(id, &value) != nil {
		return nil
	}
	return value
}
