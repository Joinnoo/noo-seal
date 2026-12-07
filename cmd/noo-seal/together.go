package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"noo/seal/nc"
	"noo/seal/store"
)

// Polls and lists: an agent reads and writes G1's polls and
// lists like any member (docs/protocol/discussions.md#doing-things-together). open and listen show each one as its card
// (the question, each option with who chose it; the title, each item with who ticked it), folded from the circle's
// chat; poll, list, vote, close, tick and add-item seal what the phones seal and print send's arguments. The server
// changes nothing: these are chat messages of kinds 3 and 4, sealed with the circle key like any other.

const togetherUsage = `  noo-seal poll <circle> "<question>" ["<option>"]…   a poll (2 to 10 options; « Oui » and « Non » if none)
  noo-seal list <circle> "<title>" ["<item>"]…        a list anyone in the circle ticks
  noo-seal vote <poll id> <option number or text|none>  vote, change your vote, or take it back
  noo-seal close <poll id> [--open]                   your own poll: close it (or open it again)
  noo-seal tick <list id> <item key or text> [--off]  tick an item (or take your tick off)
  noo-seal add-item <list id> "<text>"                add an item to a list
  noo-seal show <poll or list id>                     the poll or list as it stands now
                                    each prints send's arguments, like seal; open and listen show a poll as
                                    "poll":{question, options:[{n, text, votes:[accounts]}], closed, my_vote}
                                    and a list as "list":{title, items:[{key, text, done_by}]}
`

// toolHistoryPages: how far back open and the commands read a circle's chat to find a poll or list and its updates.
const toolHistoryPages = 50

// toolMessages reads circle's chat back from now until it holds the records of need (or the start), and opens its
// polls, lists and their updates.
func (s *session) toolMessages(h *held, need map[string]bool) []*nc.ChatMessage {
	var out []*nc.ChatMessage
	missing := len(need)
	cursor := int64(0)
	for page := 0; page < toolHistoryPages && missing > 0; page++ {
		p, err := s.c.ChatBefore(h.id, cursor)
		if err != nil {
			break
		}
		for _, m := range p.Messages {
			if m.Deleted || len(m.Ciphertext) == 0 {
				continue
			}
			cm, err := nc.ChatOpen(m.Ciphertext, h.ring, m.ID, m.Author, h.log.State)
			if err != nil || (cm.Kind != nc.ChatKindTool && cm.Kind != nc.ChatKindToolUpdate) {
				continue
			}
			if cm.Kind == nc.ChatKindTool && need[cm.ID] {
				missing--
			}
			out = append(out, cm)
		}
		if !p.More || p.Cursor == 0 {
			break
		}
		cursor = p.Cursor
	}
	return out
}

// toolCard is what open, listen and show print for a poll or a list; nil for a tool noo-seal doesn't know.
func toolCard(st *nc.ToolState, me string) (string, map[string]any) {
	if p := nc.PollOf(st); p != nil {
		opts := []map[string]any{}
		for i, o := range p.Options {
			votes := p.Votes[i]
			if votes == nil {
				votes = []string{}
			}
			opts = append(opts, map[string]any{"n": i, "text": o, "votes": votes})
		}
		card := map[string]any{"question": p.Question, "options": opts, "closed": p.Closed, "by": p.By}
		if c := p.Choice(me); c >= 0 {
			card["my_vote"] = c
		}
		return "poll", card
	}
	if l := nc.ChecklistOf(st); l != nil {
		items := []map[string]any{}
		for _, it := range l.Items {
			i := map[string]any{"key": it.Key, "text": it.Text}
			if it.DoneBy != "" {
				i["done_by"] = it.DoneBy
			}
			items = append(items, i)
		}
		return "list", map[string]any{"title": l.Title, "items": items, "by": l.By}
	}
	return "", nil
}

// toolHeading is the line a poll or a list shows as text, as the apps' chat list does (« Sondage : … »).
func toolHeading(kind string, card map[string]any) string {
	if kind == "poll" {
		return "[poll] " + card["question"].(string)
	}
	return "[list] " + card["title"].(string)
}

// updateLine says what an update did, in a few words ("[vote] Oui"), for open and listen.
func updateLine(cm *nc.ChatMessage, st *nc.ToolState) string {
	var u struct {
		Set map[string]any `json:"set"`
	}
	if v, err := nc.ParseJSON(cm.Body); err == nil {
		if o, ok := v.(map[string]any); ok {
			u.Set, _ = o["set"].(map[string]any)
		}
	}
	var poll *nc.ChatPoll
	var list *nc.ChatChecklist
	if st != nil {
		poll, list = nc.PollOf(st), nc.ChecklistOf(st)
	}
	itemText := func(key string) string {
		if list != nil {
			for _, it := range list.Items {
				if it.Key == key {
					return it.Text
				}
			}
		}
		return key
	}
	words := []string{}
	for cell, v := range u.Set {
		switch {
		case cell == "me.vote" && v == nil:
			words = append(words, "[vote] taken back")
		case cell == "me.vote":
			n, _ := v.(json.Number).Int64()
			if poll != nil && n >= 0 && int(n) < len(poll.Options) {
				words = append(words, "[vote] "+poll.Options[n])
			} else {
				words = append(words, fmt.Sprintf("[vote] option %d", n))
			}
		case cell == "owner.closed" && v == true:
			words = append(words, "[poll closed]")
		case cell == "owner.closed":
			words = append(words, "[poll opened again]")
		case strings.HasPrefix(cell, "any.item.") && v == nil:
			words = append(words, "[item removed] "+strings.TrimPrefix(cell, "any.item."))
		case strings.HasPrefix(cell, "any.item."):
			s, _ := v.(string)
			words = append(words, "[item added] "+s)
		case strings.HasPrefix(cell, "claim.done.") && v == nil:
			words = append(words, "[untick] "+itemText(strings.TrimPrefix(cell, "claim.done.")))
		case strings.HasPrefix(cell, "claim.done."):
			words = append(words, "[tick] "+itemText(strings.TrimPrefix(cell, "claim.done.")))
		default:
			words = append(words, "[update] "+cell)
		}
	}
	return strings.Join(words, " · ")
}

// togetherInPage fills, in open's output, each poll, list and update of the page: the update's words, and on the last
// message of the page that touches a tool, that tool's card as it stands now (folded from the circle's chat).
func (s *session) togetherInPage(rows []map[string]any, opened []*nc.ChatMessage, hs map[string]*held) {
	need := map[string]map[string]bool{} // circle → tool ids
	for _, cm := range opened {
		if cm == nil {
			continue
		}
		id := cm.ID
		if cm.Kind == nc.ChatKindToolUpdate {
			id = cm.Ref
		} else if cm.Kind != nc.ChatKindTool {
			continue
		}
		if need[cm.CircleID] == nil {
			need[cm.CircleID] = map[string]bool{}
		}
		need[cm.CircleID][id] = true
	}
	states := map[string]*nc.ToolState{}
	for circle, ids := range need {
		h := hs[circle]
		if h == nil {
			continue
		}
		msgs := s.toolMessages(h, ids)
		for _, cm := range opened {
			if cm != nil && cm.CircleID == circle {
				msgs = append(msgs, cm)
			}
		}
		for id, st := range nc.ChatToolsFold(msgs) {
			states[id] = st
		}
	}
	last := map[string]int{}
	for i, cm := range opened {
		if cm == nil {
			continue
		}
		switch cm.Kind {
		case nc.ChatKindTool:
			last[cm.ID] = i
			if kind, card := toolCard(states[cm.ID], s.a.Secrets.AccountID); card != nil {
				rows[i]["text"] = toolHeading(kind, card)
			} else {
				rows[i]["text"] = "[a tool this noo-seal doesn't know: noo-seal update]"
			}
		case nc.ChatKindToolUpdate:
			last[cm.Ref] = i
			rows[i]["update_of"] = cm.Ref
			rows[i]["text"] = updateLine(cm, states[cm.Ref])
		}
		delete(rows[i], "kind")
	}
	for id, i := range last {
		if kind, card := toolCard(states[id], s.a.Secrets.AccountID); card != nil {
			card["id"] = id
			rows[i][kind] = card
		}
	}
}

// findTool is the poll or list id as it stands now, and the circle it is in (only, if set, limits the search).
func (s *session) findTool(id, only string) (*held, *nc.ToolState, error) {
	if !nc.IsMessageID(id) {
		return nil, nil, refuse("give the poll's or list's message id (m_…), as open and listen show it")
	}
	for cid, h := range s.loaded() {
		if only != "" && cid != only {
			continue
		}
		if st := nc.ChatToolsFold(s.toolMessages(h, map[string]bool{id: true}))[id]; st != nil {
			return h, st, nil
		}
	}
	return nil, nil, refuse("no poll or list %s in the chats this agent reads", id)
}

func togetherCmd(a *store.Agent, cmd string, args []string, stdout io.Writer) error {
	only := ""
	var rest []string
	flags := map[string]bool{}
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--circle" && i+1 < len(args):
			only = args[i+1]
			i++
		case args[i] == "--open" || args[i] == "--off":
			flags[args[i]] = true
		default:
			rest = append(rest, args[i])
		}
	}
	switch cmd {
	case "poll", "list":
		if len(rest) < 2 {
			return usageErr{}
		}
		var body []byte
		var err error
		if cmd == "poll" {
			body, err = nc.PollBody(rest[1], rest[2:])
		} else {
			body, err = nc.ListBody(rest[1], rest[2:])
		}
		if err != nil {
			return refuse("%v", err)
		}
		s, h, err := sealSession(a, rest[0])
		if err != nil {
			return err
		}
		in, err := nc.SealChatTool(body, s.a.Secrets.AccountID, h.ring, s.me, time.Now().UnixMilli())
		if err != nil {
			return refuse("didn't seal (%s)", errName(err))
		}
		return printJSON(stdout, map[string]any{"circle_id": h.id, "message": in})
	}
	if len(rest) < 1 {
		return usageErr{}
	}
	s, err := newSession(a)
	if err != nil {
		return err
	}
	if _, err := s.sync(only); err != nil {
		return err
	}
	h, st, err := s.findTool(rest[0], only)
	if err != nil {
		return err
	}
	me := s.a.Secrets.AccountID
	if cmd == "show" {
		kind, card := toolCard(st, me)
		if card == nil {
			return refuse("%s is a tool this noo-seal doesn't know: noo-seal update", st.ID)
		}
		card["id"] = st.ID
		return printJSON(stdout, map[string]any{"circle_id": h.id, kind: card})
	}
	poll, list := nc.PollOf(st), nc.ChecklistOf(st)
	var body []byte
	switch cmd {
	case "vote":
		if poll == nil {
			return refuse("%s isn't a poll", st.ID)
		}
		if len(rest) != 2 {
			return refuse("vote takes the poll's id and an option: its number (0 is the first) or its text, or none")
		}
		if poll.Closed && poll.By != me {
			return refuse("this poll is closed: its author closed it")
		}
		n := -2
		if rest[1] == "none" {
			n = -1
		} else if i, err := strconv.Atoi(rest[1]); err == nil && i >= 0 && i < len(poll.Options) {
			n = i
		} else {
			for i, o := range poll.Options {
				if strings.EqualFold(o, strings.TrimSpace(rest[1])) {
					n = i
				}
			}
		}
		if n == -2 {
			return refuse("no option %q: the options are %s", rest[1], numbered(poll.Options))
		}
		body = nc.VoteBody(n)
	case "close":
		if poll == nil {
			return refuse("%s isn't a poll", st.ID)
		}
		if poll.By != me {
			return refuse("only the poll's author closes it")
		}
		body = nc.CloseBody(!flags["--open"])
	case "tick":
		if list == nil {
			return refuse("%s isn't a list", st.ID)
		}
		if len(rest) != 2 {
			return refuse("tick takes the list's id and an item: its key or its text")
		}
		var item *nc.ChecklistItem
		for i, it := range list.Items {
			if it.Key == rest[1] || strings.EqualFold(it.Text, strings.TrimSpace(rest[1])) {
				item = &list.Items[i]
				break
			}
		}
		if item == nil {
			texts := []string{}
			for _, it := range list.Items {
				texts = append(texts, it.Key+" "+strconv.Quote(it.Text))
			}
			return refuse("no item %q in this list: %s", rest[1], strings.Join(texts, ", "))
		}
		off := flags["--off"]
		switch {
		case !off && item.DoneBy != "":
			return refuse("%q is already ticked by %s", item.Text, item.DoneBy)
		case off && item.DoneBy == "":
			return refuse("%q isn't ticked", item.Text)
		case off && item.DoneBy != me && list.By != me:
			return refuse("only %s, who ticked it, or the list's author takes the tick off", item.DoneBy)
		}
		if body, err = nc.TickBody(item.Key, !off); err != nil {
			return refuse("didn't seal (%s)", errName(err))
		}
	case "add-item":
		if list == nil {
			return refuse("%s isn't a list", st.ID)
		}
		if len(rest) != 2 {
			return refuse("add-item takes the list's id and the item's text")
		}
		if len(list.Items) >= nc.ToolMaxItems {
			return refuse("this list already has %d items", nc.ToolMaxItems)
		}
		if body, err = nc.ItemBody(nc.NewItemKey(time.Now().UnixMilli()), rest[1]); err != nil {
			return refuse("%v", err)
		}
	default:
		return usageErr{}
	}
	if st.Closed() && st.By != me {
		return refuse("this %s is closed: its author closed it", st.Tool)
	}
	// Sealed under the circle's current key, as any message.
	s2, h2, err := sealSession(a, h.id)
	if err != nil {
		return err
	}
	in, err := nc.SealChatToolUpdate(st.ID, body, me, h2.ring, s2.me, time.Now().UnixMilli())
	if err != nil {
		return refuse("didn't seal (%s)", errName(err))
	}
	return printJSON(stdout, map[string]any{"circle_id": h2.id, "message": in})
}

func numbered(opts []string) string {
	parts := make([]string, len(opts))
	for i, o := range opts {
		parts[i] = fmt.Sprintf("%d %q", i, o)
	}
	return strings.Join(parts, ", ")
}
