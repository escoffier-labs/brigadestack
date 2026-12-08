// Package antigravity imports Antigravity CLI step transcripts.
package antigravity

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/adapter"
	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/sources"
)

const (
	kind      = "antigravity"
	systemDir = ".system_generated"
)

var conversationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func DefaultRoot() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".gemini", "antigravity-cli", "brain")
}

type session struct {
	id         string
	transcript string
}

func openBrain(path string) (*os.Root, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s: expected an Antigravity CLI brain directory", path)
	}
	return os.OpenRoot(path)
}

func CountSessions(path string) (int, error) {
	root, err := openBrain(path)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	var g generator
	_, sessions, err := g.listSessions(root)
	return len(sessions), err
}

func Generate(path string, opts sources.Options, w io.Writer) (sources.Result, error) {
	since, hasSince, err := sources.ParseSince(opts.Since)
	if err != nil {
		return sources.Result{}, err
	}
	root, err := openBrain(path)
	if err != nil {
		return sources.Result{}, err
	}
	defer root.Close()
	g := generator{opts: opts, w: w, since: since, hasSince: hasSince}
	dirs, sessions, err := g.listSessions(root)
	if err != nil {
		return g.result, err
	}
	metadata, err := g.collections(root, dirs)
	if err != nil {
		return g.result, err
	}
	for _, session := range sessions {
		if g.limited() {
			break
		}
		if err := g.emitSession(root, session, metadata[session.id]); err != nil {
			return g.result, err
		}
	}
	return g.result, nil
}

func (g *generator) listSessions(root *os.Root) ([]string, []session, error) {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, nil, err
	}
	var dirs []string
	var sessions []session
	for _, entry := range entries {
		id := entry.Name()
		if !conversationID.MatchString(id) || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !entry.IsDir() {
			g.warn(nil, id, 0, "expected a session directory, skipped")
			continue
		}
		logs := filepath.Join(id, systemDir, "logs")
		path := filepath.Join(logs, "transcript_full.jsonl")
		info, err := noSymlinks(root, path)
		if errors.Is(err, fs.ErrNotExist) {
			path = filepath.Join(logs, "transcript.jsonl")
			info, err = noSymlinks(root, path)
		}
		if errors.Is(err, syscall.ENOTDIR) {
			g.warn(nil, path, 0, "expected a session directory, skipped")
			continue
		}
		dirs = append(dirs, id)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errSymlink) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if info.Mode().IsRegular() {
			sessions = append(sessions, session{id: id, transcript: path})
		}
	}
	return dirs, sessions, nil
}

var errSymlink = errors.New("symlink in session path")

// Like WalkDir, skip symlinks. os.Root also confines the subsequent read
// if an entry is replaced between this check and use.
func noSymlinks(root *os.Root, path string) (fs.FileInfo, error) {
	var prefix string
	var info fs.FileInfo
	for part := range strings.SplitSeq(path, string(filepath.Separator)) {
		prefix = filepath.Join(prefix, part)
		var err error
		info, err = root.Lstat(prefix)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errSymlink
		}
	}
	return info, nil
}

type subagent struct {
	ConversationID string `json:"conversationId"`
	Descriptor     struct {
		Type string `json:"typeName"`
		Role string `json:"role"`
	} `json:"subagentDescriptor"`
	SpawnStepIndex int      `json:"spawnStepIndex"`
	WorkspaceURIs  []string `json:"workspaceUris"`
}

type generator struct {
	opts     sources.Options
	w        io.Writer
	since    time.Time
	hasSince bool
	result   sources.Result
}

func (g *generator) collections(root *os.Root, dirs []string) (map[string]map[string]any, error) {
	metadata := make(map[string]map[string]any, len(dirs))
	for _, id := range dirs {
		metadata[id] = map[string]any{"harness": kind, "session_id": id}
	}
	for _, id := range dirs {
		dir := filepath.Join(id, systemDir, "subagents")
		info, err := noSymlinks(root, dir)
		if errors.Is(err, syscall.ENOTDIR) {
			g.warn(nil, dir, 0, "expected a directory in subagent path, skipped")
			continue
		}
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errSymlink) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			continue
		}
		entries, err := fs.ReadDir(root.FS(), filepath.ToSlash(dir))
		if err != nil {
			return nil, err
		}
		children := map[string]bool{}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".json") ||
				!conversationID.MatchString(strings.TrimSuffix(name, ".json")) {
				continue
			}
			path := filepath.Join(dir, name)
			link, ok, err := g.readSubagent(root, path)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			if link.ConversationID == id {
				g.warn(nil, path, 0, "session cannot be its own parent, skipped")
				continue
			}
			children[link.ConversationID] = true
			child := metadata[link.ConversationID]
			if child == nil || child["parent_conversation_id"] != nil {
				continue
			}
			child["parent_conversation_id"] = id
			child["spawn_step_index"] = link.SpawnStepIndex
			child["subagent_type"] = link.Descriptor.Type
			child["subagent_role"] = link.Descriptor.Role
			if len(link.WorkspaceURIs) > 0 {
				child["workspace_uris"] = link.WorkspaceURIs
			}
		}
		if len(children) > 0 {
			ids := make([]string, 0, len(children))
			for child := range children {
				ids = append(ids, child)
			}
			sort.Strings(ids)
			metadata[id]["subagent_conversation_ids"] = ids
		}
	}
	return metadata, nil
}

func (g *generator) readSubagent(root *os.Root, path string) (subagent, bool, error) {
	var link subagent
	f, err := root.Open(path)
	if err != nil {
		return link, false, err
	}
	defer f.Close()
	// The descriptor is metadata copied into each step. Use the shared text
	// cap to bound that contribution, too.
	data, err := io.ReadAll(io.LimitReader(f, sources.DefaultTextCap+1))
	if err != nil {
		return link, false, err
	}
	switch {
	case len(data) > sources.DefaultTextCap:
		g.result.Truncated++
		g.warn(nil, path, 0, "subagent descriptor too large, skipped")
	case json.Unmarshal(data, &link) != nil:
		g.warn(nil, path, 0, "malformed subagent JSON")
	case !conversationID.MatchString(link.ConversationID):
		g.warn(nil, path, 0, "invalid child conversation ID")
	default:
		return link, true, nil
	}
	return link, false, nil
}

func (g *generator) emitSession(root *os.Root, session session, meta map[string]any) error {
	f, err := root.Open(session.transcript)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	scan := sources.FileScan{
		Path:  filepath.Join(root.Name(), session.transcript),
		Size:  info.Size(),
		MTime: info.ModTime().UTC().Format(time.RFC3339Nano),
	}
	collection := adapter.Collection{
		ExternalID: kind + ":session:" + session.id,
		Kind:       "agent_session",
		Name:       session.id,
		Metadata:   sources.Metadata(meta),
	}
	hash := sha256.New()
	var ordinal int64
	err = sources.EachLine(io.TeeReader(f, hash), sources.MaxLineBytes, func(line []byte, tooLong bool, size int64, _ bool) error {
		ordinal++
		if g.limited() {
			return nil
		}
		if tooLong {
			g.result.Truncated++
			g.warn(&scan, session.transcript, ordinal, fmt.Sprintf("line too long (%d bytes > %d limit), skipped", size, sources.MaxLineBytes))
			return nil
		}
		return g.emitStep(collection, &scan, line, ordinal)
	})
	if err != nil {
		return err
	}
	scan.ContentHash = fmt.Sprintf("sha256:%x", hash.Sum(nil))
	g.result.Files = append(g.result.Files, scan)
	if g.opts.AfterFile != nil {
		return g.opts.AfterFile(scan)
	}
	return nil
}

func (g *generator) limited() bool {
	return g.opts.Limit > 0 && g.result.Records >= g.opts.Limit
}

func (g *generator) warn(scan *sources.FileScan, path string, ordinal int64, message string) {
	if ordinal > 0 {
		path = fmt.Sprintf("%s:%d", path, ordinal)
	}
	g.result.Warnings = append(g.result.Warnings, path+": "+message)
	if scan != nil {
		scan.Warnings++
	}
}
