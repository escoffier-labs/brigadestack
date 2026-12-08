package app

// Apply this predicate in the FTS candidate pool so excluded hits cannot
// consume either the candidate cap or the final result limit. Read the source
// from the archived item. SQLite's json_type distinguishes true from 1 and
// "true", and CASE guards JSON operations on malformed stored metadata.
const excludeEncryptedCodexReasoning = `not (
  case when json_valid(fi.metadata_json) then
    json_extract(fi.metadata_json, '$.event_type') is 'response_item'
    and json_extract(fi.metadata_json, '$.payload_type') is 'reasoning'
    and json_type(fi.metadata_json, '$.encrypted') is 'true'
  else 0 end
  and exists(select 1 from sources fs where fs.id = fi.source_id and fs.kind = 'codex')
)`

type searchHintKind string

const (
	hintShell      searchHintKind = "shell"
	hintFileEdit   searchHintKind = "file_edit"
	hintMessage    searchHintKind = "message"
	hintToolCall   searchHintKind = "tool_call"
	hintToolResult searchHintKind = "tool_result"
	hintFileChange searchHintKind = "file_change"
	hintReasoning  searchHintKind = "reasoning"
)

type searchHint struct {
	ToolKind    searchHintKind `json:"tool_kind,omitempty"`
	PayloadKind searchHintKind `json:"payload_kind,omitempty"`
}

// codexSearchHint maps exact Codex adapter metadata strings to fixed enums.
// name maps exec_command to shell and apply_patch to file_edit. payload_type
// maps message, file_change and reasoning to their same-named enums,
// function_call and custom_tool_call to tool_call, and function_call_output
// and custom_tool_call_output to tool_result.
func codexSearchHint(metadata map[string]any) *searchHint {
	var hint searchHint
	name, _ := metadata["name"].(string)
	switch name {
	case "exec_command":
		hint.ToolKind = hintShell
	case "apply_patch":
		hint.ToolKind = hintFileEdit
	}
	payloadType, _ := metadata["payload_type"].(string)
	switch payloadType {
	case "message":
		hint.PayloadKind = hintMessage
	case "function_call", "custom_tool_call":
		hint.PayloadKind = hintToolCall
	case "function_call_output", "custom_tool_call_output":
		hint.PayloadKind = hintToolResult
	case "file_change":
		hint.PayloadKind = hintFileChange
	case "reasoning":
		hint.PayloadKind = hintReasoning
	}
	if hint == (searchHint{}) {
		return nil
	}
	return &hint
}
