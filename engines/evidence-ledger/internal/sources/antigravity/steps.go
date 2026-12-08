package antigravity

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/adapter"
	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/sources"
)

type step struct {
	Index           *int            `json:"step_index"`
	Source          string          `json:"source"`
	Type            string          `json:"type"`
	Status          string          `json:"status"`
	CreatedAt       string          `json:"created_at"`
	Content         string          `json:"content"`
	Thinking        string          `json:"thinking"`
	ToolCalls       json.RawMessage `json:"tool_calls"`
	InputTokens     *int            `json:"input_tokens"`
	CacheReadTokens *int            `json:"cache_read_tokens"`
	OutputTokens    *int            `json:"output_tokens"`
	ExitCode        *int            `json:"exit_code"`
	Error           string          `json:"error"`
	TruncatedFields []string        `json:"truncated_fields"`
}

type toolCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

func (g *generator) emitStep(collection adapter.Collection, scan *sources.FileScan, line []byte, ordinal int64) error {
	data := bytes.TrimSpace(line)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil
	}
	var s step
	if err := json.Unmarshal(data, &s); err != nil || s.Index == nil {
		g.warn(scan, scan.Path, ordinal, "malformed step JSON or missing step_index")
		return nil
	}
	if !sources.KeepTimestamp(s.CreatedAt, g.since, g.hasSince) {
		return nil
	}
	truncated := len(s.TruncatedFields) > 0
	bound := func(text string) string {
		bounded := sources.TextFromAny(text, sources.DefaultTextCap)
		truncated = truncated || bounded != strings.TrimSpace(text)
		return bounded
	}
	meta := map[string]any{
		"step_index": *s.Index,
		"event_type": bound(s.Type),
		"status":     bound(s.Status),
		"source":     bound(s.Source),
	}
	for key, value := range map[string]*int{
		"input_tokens": s.InputTokens, "cache_read_tokens": s.CacheReadTokens,
		"output_tokens": s.OutputTokens, "exit_code": s.ExitCode,
	} {
		if value != nil {
			meta[key] = *value
		}
	}
	if s.Error != "" {
		meta["error"] = bound(s.Error)
	}
	if len(s.TruncatedFields) > 0 {
		raw, _ := json.Marshal(s.TruncatedFields)
		if len(raw) <= sources.DefaultTextCap {
			meta["truncated_fields"] = s.TruncatedFields
		}
	}
	calls, callsTruncated, err := decodeToolCalls(s.ToolCalls)
	if err != nil {
		g.warn(scan, scan.Path, ordinal, "malformed tool calls")
	}
	itemKind := stepKind(s.Type)
	if len(calls) > 0 {
		meta["tool_calls"] = calls
		itemKind = "tool_call"
	}
	if callsTruncated {
		meta["tool_calls_truncated"] = true
		itemKind = "tool_call"
		truncated = true
	}
	// Pi preserves thinking alongside the message text and serializes
	// tool input as JSON. Keep args structured in metadata for redaction.
	text := bound(strings.TrimSpace(s.Content) + "\n" + strings.TrimSpace(s.Thinking))
	if text == "" && len(calls) > 0 {
		names := make([]string, 0, len(calls))
		for _, call := range calls {
			names = append(names, call.Name)
		}
		text = bound(strings.Join(names, "\n"))
	}
	createdAt := bound(s.CreatedAt)
	if truncated {
		g.result.Truncated++
	}
	rec := adapter.Record{
		Schema:     adapter.SchemaV1,
		Source:     adapter.Source{Kind: kind, Name: "Antigravity CLI Sessions"},
		Collection: collection,
		Item: adapter.Item{
			ExternalID: kind + ":" + sources.StableID(collection.Name, strconv.Itoa(*s.Index)),
			Kind:       itemKind,
			CreatedAt:  createdAt,
			Text:       text,
			Tags:       []string{"agent-session", kind},
			Metadata:   sources.Metadata(meta),
		},
		Actor: sources.ActorFromRole(kind, stepRole(s.Source), ""),
		Raw:   adapter.RawRef{Format: "jsonl", Hash: "sha256:" + sources.HashBytes(line), Path: scan.Path, Ordinal: &ordinal},
	}
	sources.ApplyRedaction(&rec, g.opts)
	if err := sources.WriteRecord(g.w, rec); err != nil {
		return err
	}
	g.result.Records++
	scan.Records++
	return nil
}

func decodeToolCalls(raw json.RawMessage) ([]toolCall, bool, error) {
	if len(raw) == 0 {
		return nil, false, nil
	}
	if len(raw) > sources.DefaultTextCap {
		return nil, true, nil
	}
	var calls []toolCall
	if err := json.Unmarshal(raw, &calls); err != nil {
		return nil, false, err
	}
	truncated := false
	for i := range calls {
		// Match the shared text conversion's four levels of nesting.
		if !withinDepth(calls[i].Args, 4) {
			calls[i].Args = nil
			truncated = true
		}
	}
	return calls, truncated, nil
}

func withinDepth(value any, remaining int) bool {
	if remaining < 0 {
		return false
	}
	switch child := value.(type) {
	case map[string]any:
		for _, v := range child {
			if !withinDepth(v, remaining-1) {
				return false
			}
		}
	case []any:
		for _, v := range child {
			if !withinDepth(v, remaining-1) {
				return false
			}
		}
	}
	return true
}

func stepRole(source string) string {
	switch source {
	case "USER_EXPLICIT":
		return "user"
	case "MODEL":
		return "agent"
	default:
		return "system"
	}
}

func stepKind(stepType string) string {
	switch stepType {
	case "USER_INPUT", "PLANNER_RESPONSE", "SYSTEM_MESSAGE", "EPHEMERAL_MESSAGE":
		return "message"
	case "RUN_COMMAND":
		return "command"
	case "VIEW_FILE", "GREP_SEARCH", "LIST_DIRECTORY", "SEARCH_WEB", "READ_URL_CONTENT":
		return "tool_call"
	case "CODE_ACTION":
		return "file_edit"
	case "ERROR_MESSAGE":
		return "error"
	default:
		return "event"
	}
}
