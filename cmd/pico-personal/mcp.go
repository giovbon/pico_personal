package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/giovbon/pico_personal/examples"
	"github.com/giovbon/pico_personal/internal/config"
	"github.com/giovbon/pico_personal/internal/notetools"
	"github.com/giovbon/pico_personal/internal/storage"
	"gopkg.in/yaml.v3"
)

type toolSpec struct {
	Name, Description string
	Parameters        map[string]struct {
		Type, Description string
		Required          bool
	}
}

func (spec toolSpec) schema() any {
	props := map[string]any{}
	required := []string{}
	for key, p := range spec.Parameters {
		props[key] = map[string]string{"type": p.Type, "description": p.Description}
		if p.Required {
			required = append(required, key)
		}
	}
	return map[string]any{"name": spec.Name, "description": spec.Description, "inputSchema": map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}}
}

// Model input can populate only declared ARG_* values. It never becomes a
// command, an OS environment override or a path to a different database.
func (spec toolSpec) call(ctx context.Context, db *storage.DB, cfg config.Config, args map[string]any) (string, error) {
	env := map[string]string{"PICO_PERSONAL_IMPORT_DIR": os.Getenv("PICO_PERSONAL_IMPORT_DIR")}
	for k, v := range args {
		p, ok := spec.Parameters[k]
		if !ok {
			return "", errors.New("unexpected argument")
		}
		switch x := v.(type) {
		case string:
			ok = p.Type == "string"
		case bool:
			ok = p.Type == "boolean"
		case float64:
			ok = p.Type == "integer" && x == float64(int(x))
		default:
			ok = false
		}
		if !ok {
			return "", errors.New("invalid argument type")
		}
		env["ARG_"+strings.ToUpper(k)] = fmt.Sprint(v)
	}
	for k, p := range spec.Parameters {
		if p.Required && args[k] == nil {
			return "", errors.New("missing argument")
		}
	}
	get := func(k string) string { return env[k] }
	if notetools.IsWrite(spec.Name) {
		return notetools.Write(ctx, db, spec.Name, get, cfg)
	}
	return notetools.Run(ctx, db, spec.Name, get)
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  struct {
		Protocol  string          `json:"protocolVersion"`
		Name      string          `json:"name"`
		Arguments map[string]any  `json:"arguments"`
		CancelID  json.RawMessage `json:"requestId"`
	} `json:"params"`
}

func runMCP(ctx context.Context, cfg config.Config, in io.Reader, out io.Writer) error {
	var catalog struct{ Tools []toolSpec }
	if err := yaml.Unmarshal(examples.Tools, &catalog); err != nil {
		return err
	}
	specs := map[string]toolSpec{}
	var list []any
	for _, spec := range catalog.Tools {
		specs[spec.Name] = spec
		list = append(list, spec.schema())
	}
	db, err := storage.Open(ctx, cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return err
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	active := map[string]context.CancelFunc{}
	defer func() {
		mu.Lock()
		for _, cancel := range active {
			cancel()
		}
		mu.Unlock()
		wg.Wait()
	}()
	enc := json.NewEncoder(out)
	send := func(id json.RawMessage, result any, code int) {
		msg := map[string]any{"jsonrpc": "2.0", "id": id}
		if code != 0 {
			msg["error"] = map[string]any{"code": code, "message": "Invalid or unsupported MCP request"}
		} else {
			msg["result"] = result
		}
		mu.Lock()
		defer mu.Unlock()
		_ = enc.Encode(msg)
	}
	initialized := false
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		var req rpcMessage
		if json.Unmarshal(scanner.Bytes(), &req) != nil || req.JSONRPC != "2.0" {
			send(nil, nil, -32600)
			continue
		}
		if req.Method == "notifications/cancelled" {
			mu.Lock()
			if cancel := active[string(req.Params.CancelID)]; cancel != nil {
				cancel()
			}
			mu.Unlock()
			continue
		}
		if len(req.ID) == 0 {
			continue
		}
		if !initialized && req.Method != "initialize" && req.Method != "ping" {
			send(req.ID, nil, -32002)
			continue
		}
		switch req.Method {
		case "initialize":
			v := req.Params.Protocol
			switch v {
			case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
			default:
				v = "2025-06-18"
			}
			send(req.ID, map[string]any{"protocolVersion": v, "capabilities": map[string]any{"tools": map[string]bool{"listChanged": false}}, "serverInfo": map[string]string{"name": "pico-personal", "version": version}}, 0)
			initialized = true
		case "ping":
			send(req.ID, struct{}{}, 0)
		case "tools/list":
			send(req.ID, map[string]any{"tools": list}, 0)
		case "tools/call":
			spec, ok := specs[req.Params.Name]
			if !ok {
				send(req.ID, nil, -32602)
				continue
			}
			key := string(req.ID)
			mu.Lock()
			if active[key] != nil || len(active) >= 4 {
				mu.Unlock()
				send(req.ID, nil, -32000)
				continue
			}
			timeout := 12 * time.Second
			if notetools.IsWrite(spec.Name) {
				timeout = cfg.ApprovalWait + 15*time.Second
			}
			call, cancel := context.WithTimeout(ctx, timeout)
			active[key] = cancel
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer cancel()
				result, err := spec.call(call, db, cfg, req.Params.Arguments)
				if err != nil {
					result = "Operação indisponível, inválida ou sem autorização."
				}
				mu.Lock()
				delete(active, key)
				mu.Unlock()
				send(req.ID, map[string]any{"isError": err != nil, "content": []map[string]string{{"type": "text", "text": result}}}, 0)
			}()
		default:
			send(req.ID, nil, -32601)
		}
	}
	return scanner.Err()
}
