package scope

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

func excludedOf(b boundary.Boundary) []string {
	out := []string{}
	for _, p := range b.Excluded {
		out = append(out, p.String())
	}
	return out
}

// discover keeps every exclusion, as if all were on the host's segment.
func discover(ex []netip.Prefix) boundary.Boundary {
	return boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Excluded: ex}
}

func TestAnEditBetweenRunsAppliesToTheNextRun(t *testing.T) {
	s := New([]string{"10.0.0.9/32"}, discover)
	changed, tightened := s.Set([]string{"10.0.5.0/24"})

	if !changed || tightened {
		t.Fatalf("changed %v tightened %v", changed, tightened)
	}
	if got := excludedOf(s.Next()); !reflect.DeepEqual(got, []string{"10.0.5.0/24"}) {
		t.Fatalf("next %v", got)
	}
}

func TestARunIsNarrowedAtOnceButNeverWidened(t *testing.T) {
	s := New([]string{"10.0.0.9/32"}, discover)
	s.BeginRun()

	changed, tightened := s.Set([]string{"10.0.5.0/24"})
	if !changed || !tightened {
		t.Fatalf("changed %v tightened %v", changed, tightened)
	}
	if got := excludedOf(s.Enforced()); !reflect.DeepEqual(got, []string{"10.0.0.9/32", "10.0.5.0/24"}) {
		t.Fatalf("enforced during the run %v", got)
	}
	if got := s.Requested(); !reflect.DeepEqual(got, []string{"10.0.5.0/24"}) {
		t.Fatalf("requested %v", got)
	}

	if !s.EndRun() {
		t.Fatal("the run's removed exclusion going was no change")
	}
	if got := excludedOf(s.Enforced()); !reflect.DeepEqual(got, []string{"10.0.5.0/24"}) {
		t.Fatalf("enforced after the run %v", got)
	}
}

func TestOnlyRemovingDuringARunTightensNothing(t *testing.T) {
	s := New([]string{"10.0.0.9/32", "10.0.5.0/24"}, discover)
	s.BeginRun()

	if _, tightened := s.Set([]string{"10.0.5.0/24"}); tightened {
		t.Fatal("a removal tightened the run")
	}
	if got := excludedOf(s.Enforced()); len(got) != 2 {
		t.Fatalf("the run lost an exclusion: %v", got)
	}
}

func TestTheSameListIsNoChange(t *testing.T) {
	s := New([]string{"10.0.0.9/32"}, discover)
	if changed, _ := s.Set([]string{"10.0.0.9/32"}); changed {
		t.Fatal("the same exclusions were a change")
	}
}

func TestRequestedIsVerbatimButEnforcedIsMaskedAndSkipsGarbage(t *testing.T) {
	s := New(nil, discover)
	s.Set([]string{"10.0.0.9/24", "not-a-cidr", "10.0.0.0/24"})

	if got := s.Requested(); !reflect.DeepEqual(got, []string{"10.0.0.9/24", "not-a-cidr", "10.0.0.0/24"}) {
		t.Fatalf("requested %v", got)
	}
	if got := excludedOf(s.Next()); !reflect.DeepEqual(got, []string{"10.0.0.0/24"}) {
		t.Fatalf("enforced %v", got)
	}
}
