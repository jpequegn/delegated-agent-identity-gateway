package capability

import (
	"slices"
	"strings"
)

type Change struct {
	Kind         ChangeKind `json:"kind"`
	CapabilityID string     `json:"capability_id,omitempty"`
	Reason       string     `json:"reason"`
}

func Diff(previous, next Catalog) []Change {
	previousByID := make(map[string]Capability, len(previous.Capabilities))
	nextByID := make(map[string]Capability, len(next.Capabilities))
	for _, item := range previous.Capabilities {
		previousByID[item.ID] = item
	}
	for _, item := range next.Capabilities {
		nextByID[item.ID] = item
	}
	var changes []Change
	for id, before := range previousByID {
		after, exists := nextByID[id]
		if !exists {
			changes = append(changes, Change{Kind: ChangeBreaking, CapabilityID: id, Reason: "capability removed"})
			continue
		}
		if before.SourceOperation != after.SourceOperation || before.Audience != after.Audience || before.Effect != after.Effect {
			changes = append(changes, Change{Kind: ChangeBreaking, CapabilityID: id, Reason: "identity, audience, or effect changed"})
			continue
		}
		beforeScopes := sorted(before.Scopes)
		afterScopes := sorted(after.Scopes)
		switch {
		case slices.Equal(beforeScopes, afterScopes) && before.ResourcePattern == after.ResourcePattern:
			continue
		case isSubset(afterScopes, beforeScopes) && resourceNarrower(before.ResourcePattern, after.ResourcePattern):
			changes = append(changes, Change{Kind: ChangeNarrowing, CapabilityID: id, Reason: "authority narrowed"})
		default:
			changes = append(changes, Change{Kind: ChangeBroadening, CapabilityID: id, Reason: "authority broadened or changed ambiguously"})
		}
	}
	for id := range nextByID {
		if _, exists := previousByID[id]; !exists {
			changes = append(changes, Change{Kind: ChangeBroadening, CapabilityID: id, Reason: "capability added"})
		}
	}
	if len(changes) == 0 {
		return []Change{{Kind: ChangeCompatible, Reason: "no authority change"}}
	}
	slices.SortFunc(changes, func(left, right Change) int { return strings.Compare(left.CapabilityID, right.CapabilityID) })
	return changes
}

func HasBroadening(changes []Change) bool {
	for _, change := range changes {
		if change.Kind == ChangeBroadening || change.Kind == ChangeBreaking {
			return true
		}
	}
	return false
}

func sorted(values []string) []string {
	result := append([]string(nil), values...)
	slices.Sort(result)
	return result
}

func isSubset(candidate, authority []string) bool {
	for _, value := range candidate {
		if !slices.Contains(authority, value) {
			return false
		}
	}
	return true
}

func resourceNarrower(before, after string) bool {
	return before == after || (strings.HasSuffix(before, "*") && strings.HasPrefix(after, strings.TrimSuffix(before, "*")))
}
