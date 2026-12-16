package agent

// Cold digests fold only the default overview. Expansion returns real member
// ids and compact lineage; node_detail continues to return canonical evidence.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"antifox/db"
	actool "antifox/engine/tool"
)

const overviewDigestBodyRunes = 2000

func coldDigestsRecent(store *db.ExplorationStore, limit int) (shown []map[string]any, moreIDs []int64, moreTotal int) {
	active, err := store.ActiveDigests()
	if err != nil || len(active) == 0 {
		return nil, nil, 0
	}
	type item struct {
		entry     map[string]any
		freshness int64
	}
	items := make([]item, 0, len(active))
	for _, digest := range active {
		var payload struct {
			Body string `json:"body"`
		}
		_ = json.Unmarshal(digest.Payload, &payload)
		members, err := store.DigestMembers(digest.ID)
		if err != nil {
			continue
		}
		var freshest int64
		if len(members) > 0 {
			freshest = members[len(members)-1]
		}
		items = append(items, item{
			entry: map[string]any{
				"id":           digest.ID,
				"body":         clipRunes(payload.Body, overviewDigestBodyRunes),
				"member_count": len(members),
			},
			freshness: freshest,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].freshness == items[j].freshness {
			return items[i].entry["id"].(int64) > items[j].entry["id"].(int64)
		}
		return items[i].freshness > items[j].freshness
	})
	const maxOverflowIDs = 50
	for i, item := range items {
		if i < limit {
			shown = append(shown, item.entry)
			continue
		}
		moreTotal++
		if len(moreIDs) < maxOverflowIDs {
			moreIDs = append(moreIDs, item.entry["id"].(int64))
		}
	}
	return shown, moreIDs, moreTotal
}

// hiddenMembersFor applies revival at render time. A covered member is hidden
// only while it remains structurally cold. Fail open to showing real nodes if
// the hot graph cannot be loaded.
func hiddenMembersFor(store *db.ExplorationStore) func(int64) bool {
	covered, err := store.CoveredMembers()
	if err != nil || len(covered) == 0 {
		return func(int64) bool { return false }
	}
	g, _, err := loadColdGraph(store)
	if err != nil {
		return func(int64) bool { return false }
	}
	hot := g.hotSet()
	return func(id int64) bool {
		_, folded := covered[id]
		return folded && !hot[id]
	}
}

func digestMemberEntry(store *db.ExplorationStore, id int64, parentsOf, yieldsOf, factFrom map[int64][]int64) map[string]any {
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		return map[string]any{"id": id, "missing": true}
	}
	entry := compactNode(node)
	entry["kind"] = node.Kind
	if confidence := nodeConfidence(node); confidence != "" {
		entry["confidence"] = confidence
	}
	if parents := parentsOf[id]; len(parents) > 0 {
		entry["parents"] = parents
	}
	if yields := yieldsOf[id]; len(yields) > 0 {
		entry["yields"] = yields
	}
	if from := factFrom[id]; len(from) > 0 {
		entry["from_intent"] = from[0]
	}
	return entry
}

func digestExpansionLineage(store *db.ExplorationStore, members []int64) (parentsOf, yieldsOf, factFrom map[int64][]int64) {
	parentsOf = map[int64][]int64{}
	yieldsOf = map[int64][]int64{}
	factFrom = map[int64][]int64{}
	edges, err := store.EdgesForNodes(members, 5000)
	if err != nil {
		return parentsOf, yieldsOf, factFrom
	}
	for _, edge := range edges {
		switch edge.Rel {
		case db.RelDerivedFrom, db.RelSpawns:
			parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
		case db.RelYields:
			yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
			factFrom[edge.To] = append(factFrom[edge.To], edge.From)
		}
	}
	return parentsOf, yieldsOf, factFrom
}

func (t *ToolSet) expandDigest() actool.CoreTool {
	return readTool("expand_digest",
		"Expand a cold digest into its real member nodes (id/kind/summary/state/confidence and compact lineage), paginated. Use node_detail(member_id) for full canonical detail and evidence. Works for active and superseded digests.",
		obj(map[string]any{
			"id":        idp("digest node id from graph_overview cold_digests or cold_digests_more"),
			"page":      intp("1-based page number (default 1)"),
			"page_size": intp("members per page (default 100, max 500)"),
		}, "id"),
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var input struct {
				ID       json.RawMessage `json:"id"`
				Page     int             `json:"page"`
				PageSize int             `json:"page_size"`
			}
			_ = json.Unmarshal(raw, &input)
			id := pid(input.ID)
			if id <= 0 {
				return actool.Errorf("id is required"), nil
			}
			digest, err := t.ts.GetNode(id)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("load digest %d: %v", id, err)), nil
			}
			if digest == nil || digest.Kind != db.KindDigest {
				return actool.Errorf(fmt.Sprintf("exploration node %d is not a digest", id)), nil
			}
			var payload struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(digest.Payload, &payload)
			members, err := t.ts.DigestMembers(id)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("load digest %d members: %v", id, err)), nil
			}
			// Superseded digests retain their payload after derived covers edges
			// are removed, so their original members remain inspectable.
			if len(members) == 0 && digest.State == db.StateDigestSuperseded {
				members = digestMemberIDs(digest)
				sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
			}
			page, pageSize := input.Page, input.PageSize
			if page < 1 {
				page = 1
			}
			if pageSize <= 0 {
				pageSize = 100
			}
			if pageSize > 500 {
				pageSize = 500
			}
			start := (page - 1) * pageSize
			if start > len(members) {
				start = len(members)
			}
			end := min(len(members), start+pageSize)
			pageMembers := members[start:end]
			parentsOf, yieldsOf, factFrom := digestExpansionLineage(t.ts, pageMembers)
			entries := make([]map[string]any, 0, len(pageMembers))
			for _, member := range pageMembers {
				entries = append(entries, digestMemberEntry(t.ts, member, parentsOf, yieldsOf, factFrom))
			}
			return jsonResult(map[string]any{
				"id":           id,
				"state":        digest.State,
				"body":         payload.Body,
				"member_count": len(members),
				"page":         page,
				"page_size":    pageSize,
				"has_more":     end < len(members),
				"members":      entries,
			})
		})
}
