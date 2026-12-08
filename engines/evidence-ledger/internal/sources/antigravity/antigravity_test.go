package antigravity

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/adapter"
	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/sources"
)

const (
	fixture   = "../../../testdata/harnesses/antigravity-cli.fixture/brain"
	parentID  = "00000000-0000-4000-8000-000000000001"
	childID   = "00000000-0000-4000-8000-000000000002"
	missingID = "00000000-0000-4000-8000-000000000003"
	logDir    = ".system_generated/logs"
)

func TestGenerateFixture(t *testing.T) {
	root := filepath.Join(t.TempDir(), "brain")
	if err := os.CopyFS(filepath.Dir(root), os.DirFS(filepath.Dir(fixture))); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, parentID, ".git", logDir, "transcript_full.jsonl"),
		`{"step_index":100,"content":"Directory decoy"}`+"\n")
	writeFile(t, filepath.Join(filepath.Dir(root), "escape", logDir, "transcript_full.jsonl"),
		`{"step_index":101,"content":"Escape decoy"}`+"\n")
	count, err := CountSessions(root)
	if err != nil || count != 2 {
		t.Fatalf("CountSessions = %d, %v", count, err)
	}
	result, records, raw := generateFixture(t, root, sources.Options{})
	if result.Records != 18 || len(records) != 18 || len(result.Files) != 2 {
		t.Fatalf("expected one item per step in two transcripts, got %+v", result)
	}
	if len(result.Warnings) != 2 || !strings.Contains(strings.Join(result.Warnings, "\n"), "invalid child conversation ID") {
		t.Fatalf("expected malformed JSON and bad ID warnings, got %v", result.Warnings)
	}
	for _, excluded := range []string{"escape", "Fallback decoy", "Artifact decoy", "database decoy", "Directory decoy", "Escape decoy", "ignored field marker"} {
		if strings.Contains(raw, excluded) {
			t.Fatalf("unexpected %q in adapter output", excluded)
		}
	}
	ids := map[string]bool{}
	for _, rec := range records {
		if rec.Schema != adapter.SchemaV1 || rec.Source.Kind != "antigravity" ||
			rec.Collection.Kind != "agent_session" || len(rec.Relations) != 0 ||
			len(rec.Artifacts) != 0 || ids[rec.Item.ExternalID] || rec.Item.CreatedAt != "2026-07-01T09:00:00Z" {
			t.Fatalf("unexpected record: %+v", rec)
		}
		ids[rec.Item.ExternalID] = true
	}
	parent := records[0]
	parentMeta := metadata(t, parent.Collection.Metadata)
	if parent.Collection.Name != parentID || parent.Collection.ExternalID != "antigravity:session:"+parentID ||
		!reflect.DeepEqual(parentMeta["subagent_conversation_ids"], []any{childID, missingID}) || parentMeta["workspace_uris"] != nil {
		t.Fatalf("parent collection = %+v, metadata = %v", parent.Collection, parentMeta)
	}
	child := records[17]
	childMeta := metadata(t, child.Collection.Metadata)
	if child.Collection.Name != childID || childMeta["parent_conversation_id"] != parentID ||
		childMeta["spawn_step_index"] != float64(1) || childMeta["subagent_type"] != "reviewer" ||
		childMeta["subagent_role"] != "sample review" ||
		!reflect.DeepEqual(childMeta["workspace_uris"], []any{"file:///workspaces/demo-project"}) {
		t.Fatalf("child collection = %+v, metadata = %v", child.Collection, childMeta)
	}
	if parent.Actor.Type != "human" || child.Actor.Type != "agent" || records[10].Actor.Type != "system" ||
		!strings.Contains(parent.Item.Text, "as an instruction") {
		t.Fatalf("unexpected actors or content: %+v, %+v, %+v", parent, child, records[10])
	}
	planner := metadata(t, records[1].Item.Metadata)
	command := metadata(t, records[3].Item.Metadata)
	if !strings.Contains(records[1].Item.Text, "Check the example inputs.") ||
		planner["input_tokens"] != float64(31) || planner["cache_read_tokens"] != float64(4) || planner["output_tokens"] != float64(12) ||
		metadata(t, records[2].Item.Metadata)["status"] != "RUNNING" ||
		command["exit_code"] != float64(0) || records[3].Item.Kind != "tool_call" ||
		!strings.Contains(string(records[3].Item.Metadata), `"nested":{"file_path":`) ||
		!strings.Contains(string(records[3].Item.Metadata), `"name":"sample_tool"`) ||
		metadata(t, records[14].Item.Metadata)["error"] != "Contact reader@example.com for this sample." ||
		records[16].Item.Kind != "event" {
		t.Fatalf("unexpected step mapping: %v, %v", planner, command)
	}
}

func TestGenerateRedactsFixture(t *testing.T) {
	_, _, raw := generateFixture(t, fixture, sources.Options{
		RedactPaths: true, RedactSecrets: true, RedactEmails: true, RedactURLs: true, RedactHostnames: true,
	})
	for _, needle := range []string{"fixture-placeholder", "reader@example.com", "https://", "demo.example.com", "/workspaces/demo-project"} {
		if strings.Contains(raw, needle) {
			t.Errorf("redacted output contains %q", needle)
		}
	}
}

func TestGenerateSkipsSymlinks(t *testing.T) {
	outside := t.TempDir()
	const line = `{"step_index":1,"source":"MODEL","type":"GENERIC","status":"DONE","created_at":"2026-07-01T09:00:00Z","content":"outside marker"}` + "\n"
	writeFile(t, filepath.Join(outside, logDir, "transcript_full.jsonl"), line)
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, childID)); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, parentID, logDir, "transcript.jsonl"), strings.ReplaceAll(line, "outside marker", "fallback marker"))
	if err := os.Symlink(filepath.Join(outside, logDir, "transcript_full.jsonl"), filepath.Join(root, parentID, logDir, "transcript_full.jsonl")); err != nil {
		t.Fatal(err)
	}
	_, _, raw := generateFixture(t, root, sources.Options{})
	if strings.Contains(raw, "outside marker") || strings.Contains(raw, "fallback marker") {
		t.Fatal("a symlink supplied a transcript or triggered the missing-full fallback")
	}
}

func TestGenerateBounds(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, parentID, logDir, "transcript_full.jsonl")
	nested := strings.Repeat(`{"next":`, 12) + `"hidden"` + strings.Repeat("}", 12)
	writeFile(t, path, strings.Repeat("x", sources.MaxLineBytes+1)+"\n"+
		`{"step_index":2,"type":"GENERIC","tool_calls":[{"name":"sample_tool","args":`+nested+`}]}`+"\n"+
		`{"step_index":3,"type":"GENERIC","content":"record after bounds"}`+"\n")
	result, _, raw := generateFixture(t, root, sources.Options{})
	if result.Records != 2 || result.Truncated != 2 || len(result.Warnings) != 1 ||
		strings.Contains(raw, "hidden") || !strings.Contains(raw, "record after bounds") {
		t.Fatalf("bounds result = %+v, records = %s", result, raw)
	}
}

func TestGenerateSkipsNonDirectorySessionPaths(t *testing.T) {
	for _, component := range []string{"session", systemDir, "logs"} {
		t.Run(component, func(t *testing.T) {
			root := t.TempDir()
			writeTranscript(t, root, parentID, `{"step_index":1}`)
			path := filepath.Join(root, childID)
			switch component {
			case systemDir:
				path = filepath.Join(path, systemDir)
			case "logs":
				path = filepath.Join(path, systemDir, "logs")
			}
			writeFile(t, path, "regular file")

			count, err := CountSessions(root)
			if count != 1 || err != nil {
				t.Errorf("CountSessions = %d, %v, want 1, nil", count, err)
			}
			result, records, _ := generateFixture(t, root, sources.Options{})
			if len(records) != 1 || records[0].Collection.Name != parentID {
				t.Fatalf("expected only the valid session, got %v", records)
			}
			if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], childID) {
				t.Fatalf("expected a warning for %s, got %v", childID, result.Warnings)
			}
		})
	}
}

func TestGenerateSkipsSelfParent(t *testing.T) {
	root := t.TempDir()
	writeTranscript(t, root, parentID, `{"step_index":1}`)
	writeFile(t, descriptorPath(root, parentID, parentID), `{"conversationId":"`+parentID+`"}`)

	result, records, _ := generateFixture(t, root, sources.Options{})
	meta := metadata(t, records[0].Collection.Metadata)
	if meta["parent_conversation_id"] != nil || meta["subagent_conversation_ids"] != nil {
		t.Errorf("self-link in collection metadata: %v", meta)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], parentID) ||
		!strings.Contains(result.Warnings[0], "own parent") {
		t.Fatalf("expected a self-parent warning for %s, got %v", parentID, result.Warnings)
	}
}

func TestGenerateKeepsMutualSubagentLinks(t *testing.T) {
	root := t.TempDir()
	for _, pair := range [][2]string{{parentID, childID}, {childID, parentID}} {
		writeTranscript(t, root, pair[0], `{"step_index":1}`)
		writeFile(t, descriptorPath(root, pair[0], pair[1]), `{"conversationId":"`+pair[1]+`"}`)
	}
	result, records, _ := generateFixture(t, root, sources.Options{})
	if len(records) != 2 || len(result.Warnings) != 0 {
		t.Fatalf("expected both sessions without warnings, got %+v", result)
	}
	for i, rec := range records {
		otherID := records[1-i].Collection.Name
		meta := metadata(t, rec.Collection.Metadata)
		if meta["parent_conversation_id"] != otherID || !reflect.DeepEqual(meta["subagent_conversation_ids"], []any{otherID}) {
			t.Errorf("expected mutual links for %s, got %v", rec.Collection.Name, meta)
		}
	}
}

func TestDecodeToolCallsSizeBoundary(t *testing.T) {
	const base = `[{"name":"sample_tool","args":{"text":""}}]`
	for _, size := range []int{4000, 4001} {
		padding := strings.Repeat("x", size-len(base))
		raw := strings.Replace(base, `""`, `"`+padding+`"`, 1)
		calls, truncated, err := decodeToolCalls(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		if size == 4000 {
			if truncated || len(calls) != 1 || calls[0].Args["text"] != padding {
				t.Errorf("expected an intact 4000-byte tool call, got %d calls, truncated = %v", len(calls), truncated)
			}
		} else if !truncated || len(calls) != 0 {
			t.Errorf("expected a dropped 4001-byte tool call, got %d calls, truncated = %v", len(calls), truncated)
		}
	}
}

func TestDecodeToolCallsDepthBoundary(t *testing.T) {
	raw := json.RawMessage(`[
		{"name":"keep","args":{"next":[{"next":{"value":"four"}}]}},
		{"name":"drop","args":{"next":[{"next":{"value":["five"]}}]}}
	]`)
	calls, truncated, err := decodeToolCalls(raw)
	wantArgs := map[string]any{"next": []any{map[string]any{"next": map[string]any{"value": "four"}}}}
	if err != nil || !truncated || len(calls) != 2 ||
		calls[0].Name != "keep" || !reflect.DeepEqual(calls[0].Args, wantArgs) ||
		calls[1].Name != "drop" || calls[1].Args != nil {
		t.Fatalf("expected the four-level args kept and the five-level args dropped, got %+v, truncated = %v, err = %v", calls, truncated, err)
	}
}

func TestGenerateDescriptorSizeBoundary(t *testing.T) {
	root := t.TempDir()
	writeTranscript(t, root, parentID, `{"step_index":1}`)
	for _, test := range []struct {
		id   string
		size int
	}{{childID, 4000}, {missingID, 4001}} {
		body := `{"conversationId":"` + test.id + `"}`
		writeFile(t, descriptorPath(root, parentID, test.id), body+strings.Repeat(" ", test.size-len(body)))
	}
	result, records, _ := generateFixture(t, root, sources.Options{})
	meta := metadata(t, records[0].Collection.Metadata)
	if !reflect.DeepEqual(meta["subagent_conversation_ids"], []any{childID}) ||
		result.Truncated != 1 || len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], missingID+".json") {
		t.Fatalf("expected only the 4000-byte descriptor, got %v, result = %+v", meta, result)
	}
}

func TestGenerateIgnoresSymlinkedDescriptor(t *testing.T) {
	root := t.TempDir()
	writeTranscript(t, root, parentID, `{"step_index":1}`)
	writeTranscript(t, root, childID, `{"step_index":1}`)
	target := filepath.Join(root, "descriptor.json")
	writeFile(t, target, `{"conversationId":"`+childID+`"}`)
	link := descriptorPath(root, parentID, childID)
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	result, records, _ := generateFixture(t, root, sources.Options{})
	if len(records) != 2 || len(result.Warnings) != 0 {
		t.Fatalf("expected both sessions without warnings, got %+v", result)
	}
	if parent := metadata(t, records[0].Collection.Metadata); parent["subagent_conversation_ids"] != nil {
		t.Errorf("symlink supplied children: %v", parent)
	}
	if child := metadata(t, records[1].Collection.Metadata); child["parent_conversation_id"] != nil {
		t.Errorf("symlink supplied a parent: %v", child)
	}
}

func TestGenerateFirstParentWins(t *testing.T) {
	root := t.TempDir()
	writeTranscript(t, root, missingID, `{"step_index":1}`)
	writeFile(t, descriptorPath(root, childID, missingID),
		`{"conversationId":"`+missingID+`","spawnStepIndex":2}`)
	writeFile(t, descriptorPath(root, parentID, missingID),
		`{"conversationId":"`+missingID+`","spawnStepIndex":1}`)
	_, records, _ := generateFixture(t, root, sources.Options{})
	if len(records) != 1 || records[0].Collection.Name != missingID {
		t.Fatalf("expected the shared child session, got %v", records)
	}
	child := metadata(t, records[0].Collection.Metadata)
	if child["parent_conversation_id"] != parentID || child["spawn_step_index"] != float64(1) {
		t.Fatalf("expected metadata from the first parent, got %v", child)
	}
}

func TestGenerateSinceIncludesCutoff(t *testing.T) {
	root := t.TempDir()
	writeTranscript(t, root, parentID,
		`{"step_index":1,"created_at":"2026-07-01T08:59:59.999999999Z","content":"before"}`,
		`{"step_index":2,"created_at":"2026-07-01T09:00:00Z","content":"cutoff"}`,
		`{"step_index":3,"created_at":"2026-07-01T09:00:00.000000001Z","content":"after"}`,
		`{"step_index":4,"content":"undated"}`)
	result, records, _ := generateFixture(t, root, sources.Options{Since: "2026-07-01T09:00:00Z"})
	if result.Records != 3 || len(records) != 3 || records[0].Item.Text != "cutoff" ||
		records[1].Item.Text != "after" || records[2].Item.Text != "undated" {
		t.Fatalf("expected cutoff, after, and undated records, got %v", records)
	}
}

func TestGenerateLimit(t *testing.T) {
	root := t.TempDir()
	writeTranscript(t, root, parentID,
		`{"step_index":1,"content":"first"}`,
		`{"step_index":2,"content":"second"}`)
	writeTranscript(t, root, childID, `{"step_index":1,"content":"third"}`)

	wantTexts := []string{"first", "second", "third"}
	for _, limit := range []int{-1, 0, 1, 2, 3} {
		wantRecords := len(wantTexts)
		if limit > 0 {
			wantRecords = limit
		}
		result, records, _ := generateFixture(t, root, sources.Options{Limit: limit})
		if result.Records != wantRecords || len(records) != wantRecords {
			t.Fatalf("limit %d: got %d records, want %d", limit, len(records), wantRecords)
		}
		for i, want := range wantTexts[:wantRecords] {
			if records[i].Item.Text != want {
				t.Errorf("limit %d: record %d = %q, want %q", limit, i, records[i].Item.Text, want)
			}
		}
		wantFiles := 1
		if wantRecords == 3 {
			wantFiles = 2
		}
		if len(result.Files) != wantFiles {
			t.Errorf("limit %d: scanned %d files, want %d", limit, len(result.Files), wantFiles)
		}
	}
}

func writeTranscript(t *testing.T, root, id string, lines ...string) {
	t.Helper()
	writeFile(t, filepath.Join(root, id, logDir, "transcript_full.jsonl"), strings.Join(lines, "\n")+"\n")
}

func descriptorPath(root, parent, child string) string {
	return filepath.Join(root, parent, systemDir, "subagents", child+".json")
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func generateFixture(t *testing.T, path string, opts sources.Options) (sources.Result, []adapter.Record, string) {
	t.Helper()
	var output bytes.Buffer
	result, err := Generate(path, opts, &output)
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(output.Bytes()))
	var records []adapter.Record
	for {
		var record adapter.Record
		err := d.Decode(&record)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return result, records, output.String()
}

func metadata(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
