package nc

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Polls and lists: G1's polls and lists in a chat
// (docs/protocol/discussions.md#doing-things-together), as NooCore's ChatTools.swift and noo-core's ChatTools.kt read and
// write them. A poll or a list is a kind-3 message (a tool record); a vote, a tick, an item or a close is a quiet kind-4
// message whose ref is the tool's id. The state is the record's cells, then every update in chat order (post-once's
// ToolState). Checked against vectors/together.json.

const (
	ToolMaxQuestion = 200
	ToolMaxOption   = 80
	ToolMinOptions  = 2
	ToolMaxOptions  = 10
	ToolMaxTitle    = 80
	ToolMaxItem     = 200
	ToolMaxItems    = 50
)

// ToolState is post-once's: owner (author only, last wins), any (anyone, last wins), me (one per person), claim (the
// first holder; only they or the author free it). Values are ParseJSON's: string, bool, json.Number, []any, map.
type ToolState struct {
	ID, Tool, By string
	Version      int64
	Owner, Any   map[string]any
	Me           map[string]map[string]any
	Claim        map[string]ToolClaim
}

type ToolClaim struct {
	By    string
	Value any
}

func (s *ToolState) Closed() bool { return s.Owner["closed"] == true }

// JSON is the state as the vectors' sorted JSON (state_json).
func (s *ToolState) JSON() []byte {
	claims := map[string]any{}
	for k, c := range s.Claim {
		claims[k] = map[string]any{"by": c.By, "value": c.Value}
	}
	me := map[string]any{}
	for k, m := range s.Me {
		me[k] = map[string]any(m)
	}
	return SwiftJSON(map[string]any{"any": map[string]any(s.Any), "by": s.By, "claim": claims, "id": s.ID, "me": me,
		"owner": map[string]any(s.Owner), "tool": s.Tool, "version": s.Version})
}

func toolCellName(name string) bool {
	scope, key, ok := strings.Cut(name, ".")
	if !ok || (scope != "owner" && scope != "any" && scope != "me" && scope != "claim") || len(key) < 1 || len(key) > 64 {
		return false
	}
	for _, c := range []byte(key) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func (s *ToolState) write(cells map[string]any, author string) {
	names := make([]string, 0, len(cells))
	for n := range cells {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		if !toolCellName(name) {
			continue
		}
		if s.Closed() && author != s.By {
			return
		}
		value := cells[name]
		scope, key, _ := strings.Cut(name, ".")
		switch scope {
		case "owner":
			if author != s.By {
				continue
			}
			if value == nil {
				delete(s.Owner, key)
			} else {
				s.Owner[key] = value
			}
		case "any":
			if value == nil {
				delete(s.Any, key)
			} else {
				s.Any[key] = value
			}
		case "me":
			if s.Me[key] == nil {
				s.Me[key] = map[string]any{}
			}
			if value == nil {
				delete(s.Me[key], author)
			} else {
				s.Me[key][author] = value
			}
			if len(s.Me[key]) == 0 {
				delete(s.Me, key)
			}
		default: // claim
			if held, ok := s.Claim[key]; ok {
				if value == nil {
					if author == held.By || author == s.By {
						delete(s.Claim, key)
					}
				} else if author == held.By {
					s.Claim[key] = ToolClaim{author, value}
				}
			} else if value != nil {
				s.Claim[key] = ToolClaim{author, value}
			}
		}
	}
}

// ChatOrdered is ChatFold.ordered: created at (ms), then id, each id once.
func ChatOrdered(msgs []*ChatMessage) []*ChatMessage {
	out := append([]*ChatMessage(nil), msgs...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAtMillis != out[j].CreatedAtMillis {
			return out[i].CreatedAtMillis < out[j].CreatedAtMillis
		}
		return out[i].ID < out[j].ID
	})
	seen, kept := map[string]bool{}, out[:0]
	for _, m := range out {
		if !seen[m.ID] {
			seen[m.ID] = true
			kept = append(kept, m)
		}
	}
	return kept
}

// ChatToolsFold is ChatTools.fold: every tool of a chat, its record's cells then its updates in chat order. A record
// that doesn't parse is skipped, and so are updates for a tool not held.
func ChatToolsFold(msgs []*ChatMessage) map[string]*ToolState {
	all := ChatOrdered(msgs)
	out := map[string]*ToolState{}
	for _, t := range all {
		if t.Kind != ChatKindTool || !toolRecordValid(t.Body) {
			continue
		}
		v, _ := toolJSON(t.Body)
		o := v.(map[string]any)
		ver, err := o["version"].(json.Number).Int64()
		if err != nil {
			continue
		}
		s := &ToolState{ID: t.ID, Tool: o["tool"].(string), By: t.Author, Version: ver, Owner: map[string]any{}, Any: map[string]any{},
			Me: map[string]map[string]any{}, Claim: map[string]ToolClaim{}}
		s.write(o["cells"].(map[string]any), t.Author)
		out[t.ID] = s
	}
	for _, u := range all {
		s := out[u.Ref]
		if u.Kind != ChatKindToolUpdate || s == nil || !toolUpdateValid(u.Body) {
			continue
		}
		v, _ := toolJSON(u.Body)
		s.write(v.(map[string]any)["set"].(map[string]any), u.Author)
	}
	return out
}

// ChatPoll is ChatTools.poll's: votes holds, per option, the accounts that chose it, sorted.
type ChatPoll struct {
	ID, By, Question string
	Options          []string
	Votes            [][]string
	Closed           bool
}

// Choice is the option account chose, or -1.
func (p *ChatPoll) Choice(account string) int {
	for i, v := range p.Votes {
		for _, a := range v {
			if a == account {
				return i
			}
		}
	}
	return -1
}

type ChecklistItem struct {
	Key, Text, DoneBy string // DoneBy "" when not ticked
}

type ChatChecklist struct {
	ID, By, Title string
	Items         []ChecklistItem
}

// toolLine is ChatTools.line: one line, trimmed, 1 to max characters; ok only if it was already so.
func toolLine(s string, max int) (string, bool) {
	t := strings.TrimSpace(s)
	n := utf8.RuneCountInString(t)
	if n == 0 || n > max || strings.ContainsAny(t, "\n\r\v\f\u0085  ") {
		return "", false
	}
	return t, true
}

func toolInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

// PollOf is ChatTools.poll: a poll v1 whose question and options follow the rules, else nil.
func PollOf(s *ToolState) *ChatPoll {
	if s == nil || s.Tool != "poll" || s.Version != 1 {
		return nil
	}
	q, _ := s.Owner["question"].(string)
	if t, ok := toolLine(q, ToolMaxQuestion); !ok || t != q {
		return nil
	}
	raw, ok := s.Owner["options"].([]any)
	if !ok || len(raw) < ToolMinOptions || len(raw) > ToolMaxOptions {
		return nil
	}
	opts := make([]string, len(raw))
	for i, o := range raw {
		str, ok := o.(string)
		if t, ok2 := toolLine(str, ToolMaxOption); !ok || !ok2 || t != str {
			return nil
		}
		opts[i] = str
	}
	votes := make([][]string, len(opts))
	for account, v := range s.Me["vote"] {
		if i, ok := toolInt(v); ok && i >= 0 && i < int64(len(opts)) {
			votes[i] = append(votes[i], account)
		}
	}
	for _, v := range votes {
		sort.Strings(v)
	}
	return &ChatPoll{ID: s.ID, By: s.By, Question: q, Options: opts, Votes: votes, Closed: s.Closed()}
}

// ChecklistOf is ChatTools.checklist: a list v1 whose title follows the rules; items that don't are skipped.
func ChecklistOf(s *ToolState) *ChatChecklist {
	if s == nil || s.Tool != "list" || s.Version != 1 {
		return nil
	}
	title, _ := s.Owner["title"].(string)
	if t, ok := toolLine(title, ToolMaxTitle); !ok || t != title {
		return nil
	}
	keys := []string{}
	for k := range s.Any {
		if strings.HasPrefix(k, "item.") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	l := &ChatChecklist{ID: s.ID, By: s.By, Title: title, Items: []ChecklistItem{}}
	for _, k := range keys {
		text, _ := s.Any[k].(string)
		if t, ok := toolLine(text, ToolMaxItem); !ok || t != text {
			continue
		}
		key := strings.TrimPrefix(k, "item.")
		it := ChecklistItem{Key: key, Text: text}
		if c, ok := s.Claim["done."+key]; ok && c.Value == true {
			it.DoneBy = c.By
		}
		l.Items = append(l.Items, it)
		if len(l.Items) == ToolMaxItems {
			break
		}
	}
	return l
}

// Writing, as ChatTools.pollBody … tickBody: sorted JSON, the bytes the phones write.

func toolRecord(tool string, cells map[string]any) []byte {
	return SwiftJSON(map[string]any{"cells": cells, "tool": tool, "version": 1})
}

func toolUpdate(cell string, value any) []byte {
	return SwiftJSON(map[string]any{"set": map[string]any{cell: value}})
}

// PollBody is a poll's record; "Oui" and "Non" when no options are given.
func PollBody(question string, options []string) ([]byte, error) {
	q, ok := toolLine(question, ToolMaxQuestion)
	if !ok {
		return nil, fmt.Errorf("the question must be one line of 1 to %d characters", ToolMaxQuestion)
	}
	if len(options) == 0 {
		options = []string{"Oui", "Non"}
	}
	if len(options) < ToolMinOptions || len(options) > ToolMaxOptions {
		return nil, fmt.Errorf("a poll has %d to %d options", ToolMinOptions, ToolMaxOptions)
	}
	opts := make([]any, len(options))
	for i, o := range options {
		t, ok := toolLine(o, ToolMaxOption)
		if !ok {
			return nil, fmt.Errorf("each option must be one line of 1 to %d characters", ToolMaxOption)
		}
		opts[i] = t
	}
	return toolRecord("poll", map[string]any{"owner.question": q, "owner.options": opts}), nil
}

// VoteBody votes for option index, or takes the vote back (index < 0).
func VoteBody(index int) []byte {
	if index < 0 {
		return toolUpdate("me.vote", nil)
	}
	return toolUpdate("me.vote", index)
}

// CloseBody: the poll's author closes it (true) or opens it again.
func CloseBody(closed bool) []byte { return toolUpdate("owner.closed", closed) }

// ListBody is a list's record, its first items keyed 000, 001…
func ListBody(title string, items []string) ([]byte, error) {
	t, ok := toolLine(title, ToolMaxTitle)
	if !ok {
		return nil, fmt.Errorf("the title must be one line of 1 to %d characters", ToolMaxTitle)
	}
	if len(items) > ToolMaxItems {
		return nil, fmt.Errorf("at most %d items", ToolMaxItems)
	}
	cells := map[string]any{"owner.title": t}
	for i, raw := range items {
		text, ok := toolLine(raw, ToolMaxItem)
		if !ok {
			return nil, fmt.Errorf("each item must be one line of 1 to %d characters", ToolMaxItem)
		}
		cells[fmt.Sprintf("any.item.%03d", i)] = text
	}
	return toolRecord("list", cells), nil
}

// NewItemKey is a later item's key: the time in ms, a dash, 6 random hex.
func NewItemKey(nowMillis int64) string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%d-%s", nowMillis, hex.EncodeToString(b))
}

// ItemBody adds an item (text) or removes it (text "").
func ItemBody(key, text string) ([]byte, error) {
	if !toolCellName("any.item." + key) {
		return nil, ChatBadEntry
	}
	if text == "" {
		return toolUpdate("any.item."+key, nil), nil
	}
	t, ok := toolLine(text, ToolMaxItem)
	if !ok {
		return nil, fmt.Errorf("an item must be one line of 1 to %d characters", ToolMaxItem)
	}
	return toolUpdate("any.item."+key, t), nil
}

// TickBody ticks an item, or takes the tick off.
func TickBody(key string, done bool) ([]byte, error) {
	if !toolCellName("claim.done." + key) {
		return nil, ChatBadEntry
	}
	if done {
		return toolUpdate("claim.done."+key, true), nil
	}
	return toolUpdate("claim.done."+key, nil), nil
}

// SealChatTool seals a new poll or list (kind 3, loud) in the main channel.
func SealChatTool(body []byte, author string, circle *CircleKeyring, device *DeviceIdentity, nowMillis int64) (ChatMessageIn, error) {
	return sealTogether(ChatKindTool, "", body, author, circle, device, nowMillis)
}

// SealChatToolUpdate seals a vote, a tick, an item or a close (kind 4, quiet) on the tool tool.
func SealChatToolUpdate(tool string, body []byte, author string, circle *CircleKeyring, device *DeviceIdentity, nowMillis int64) (ChatMessageIn, error) {
	if !IsMessageID(tool) {
		return ChatMessageIn{}, ChatBadEntry
	}
	return sealTogether(ChatKindToolUpdate, tool, body, author, circle, device, nowMillis)
}

func sealTogether(kind int, ref string, body []byte, author string, circle *CircleKeyring, device *DeviceIdentity, nowMillis int64) (ChatMessageIn, error) {
	id := NewMessageID()
	sealed, err := ChatSeal(kind, id, author, "", "", ref, body, circle, device, nowMillis, nil, nil)
	if err != nil {
		return ChatMessageIn{}, err
	}
	return ChatMessageIn{ID: id, Ciphertext: B64(sealed), Loud: ChatIsLoud(kind)}, nil
}
