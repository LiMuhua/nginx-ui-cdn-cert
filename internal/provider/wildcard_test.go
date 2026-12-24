package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/target"
)

func TestHasWildcard(t *testing.T) {
	cases := []struct {
		name    string
		entries []string
		want    bool
	}{
		{name: "nil", entries: nil, want: false},
		{name: "empty", entries: []string{}, want: false},
		{name: "exact only", entries: []string{"a.example.com", "b.example.com"}, want: false},
		{name: "wildcard", entries: []string{"*.example.com"}, want: true},
		{name: "mixed", entries: []string{"a.example.com", "*.example.com"}, want: true},
		{name: "uppercase trailing dot", entries: []string{" *.Example.COM. "}, want: true},
		{name: "embedded star", entries: []string{"a*b.example.com"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasWildcard(tc.entries); got != tc.want {
				t.Fatalf("HasWildcard(%v) = %v, want %v", tc.entries, got, tc.want)
			}
		})
	}
}

func TestExpandWildcardDomainsExactOnlyReturnsInactiveCopy(t *testing.T) {
	entries := []string{"a.example.com", "b.example.com"}
	called := false
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, []string{"c.example.com"}, func(int, int) string {
		called = true
		return "must not be called"
	})
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	if called {
		t.Fatalf("zeroMatchMessage was called for an exact-only config")
	}
	if expansion.Active() {
		t.Fatalf("expansion is active for an exact-only config")
	}
	if len(expanded) != len(entries) {
		t.Fatalf("expanded = %v, want %v", expanded, entries)
	}
	for i := range entries {
		if expanded[i] != entries[i] {
			t.Fatalf("expanded[%d] = %q, want %q", i, expanded[i], entries[i])
		}
	}
	// The result is a copy, not an alias of the input slice.
	expanded[0] = "mutated.example.com"
	if entries[0] != "a.example.com" {
		t.Fatalf("ExpandWildcardDomains aliased the input slice")
	}
	original := sdk.InvalidConfig(target.FieldCDNDomain, "rejected")
	if got := expansion.Annotate(original, 0); got != error(original) {
		t.Fatalf("inactive Annotate changed the error: got %v, want original %v", got, original)
	}
}

func TestExpandWildcardDomainsNilEntries(t *testing.T) {
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), nil, []string{"a.example.com"}, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains(context.Background(),nil) returned error: %v", err)
	}
	if expanded != nil {
		t.Fatalf("expanded = %#v, want nil", expanded)
	}
	if expansion.Active() {
		t.Fatalf("nil result expansion is active")
	}
}

func TestExpandWildcardDomainsExactOnlyNormalizesEntries(t *testing.T) {
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), []string{" A.Example.COM. ", "b.example.com"}, nil, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	want := []string{"a.example.com", "b.example.com"}
	if len(expanded) != len(want) {
		t.Fatalf("expanded = %v, want %v", expanded, want)
	}
	for i := range want {
		if expanded[i] != want[i] {
			t.Fatalf("expanded[%d] = %q, want %q", i, expanded[i], want[i])
		}
	}
	if expansion.Active() {
		t.Fatalf("normalized exact-only expansion is active")
	}
}

func TestExpandWildcardDomainsMixedOrderSortDedupeOrigins(t *testing.T) {
	entries := []string{"c.example.com", "*.example.com", "a.example.com", "*.sub.example.com"}
	actual := []string{
		"z.example.com", "a.example.com", "x.sub.example.com", "b.example.com",
		"c.example.com", "deep.sub.example.com", "very.deep.sub.example.com",
		"other.org", "a.example.com",
	}
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	wantExpanded := []string{
		"c.example.com",
		"a.example.com",
		"b.example.com",
		"z.example.com",
		"deep.sub.example.com",
		"x.sub.example.com",
	}
	if !equalStrings(expanded, wantExpanded) {
		t.Fatalf("expanded = %v, want %v", expanded, wantExpanded)
	}
	wantOrigins := []DomainOrigin{
		{Entry: 1, Wildcard: false},
		{Entry: 2, Wildcard: true},
		{Entry: 2, Wildcard: true},
		{Entry: 2, Wildcard: true},
		{Entry: 4, Wildcard: true},
		{Entry: 4, Wildcard: true},
	}
	if !equalOrigins(expansion.origins, wantOrigins) {
		t.Fatalf("origins = %+v, want %+v", expansion.origins, wantOrigins)
	}
	if expansion.total != len(entries) {
		t.Fatalf("expansion.total = %d, want %d", expansion.total, len(entries))
	}
	if !expansion.Active() {
		t.Fatalf("expansion is not active after wildcard expansion")
	}
}

func TestExpandWildcardDomainsNormalizesCaseTrailingDotAndDedupesActual(t *testing.T) {
	entries := []string{" *.Example.COM. "}
	actual := []string{"B.Example.COM.", "a.example.com", "A.example.com.", "bad..example.com"}
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	want := []string{"a.example.com", "b.example.com"}
	if !equalStrings(expanded, want) {
		t.Fatalf("expanded = %v, want %v", expanded, want)
	}
	wantOrigins := []DomainOrigin{{Entry: 1, Wildcard: true}, {Entry: 1, Wildcard: true}}
	if !equalOrigins(expansion.origins, wantOrigins) {
		t.Fatalf("origins = %+v, want %+v", expansion.origins, wantOrigins)
	}
}

func TestExpandWildcardDomainsMultipleWildcardsKeepEntryOrder(t *testing.T) {
	entries := []string{"*.sub.example.com", "*.example.com"}
	actual := []string{"b.example.com", "a.example.com", "z.sub.example.com", "y.sub.example.com"}
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	want := []string{"y.sub.example.com", "z.sub.example.com", "a.example.com", "b.example.com"}
	if !equalStrings(expanded, want) {
		t.Fatalf("expanded = %v, want %v", expanded, want)
	}
	wantOrigins := []DomainOrigin{
		{Entry: 1, Wildcard: true},
		{Entry: 1, Wildcard: true},
		{Entry: 2, Wildcard: true},
		{Entry: 2, Wildcard: true},
	}
	if !equalOrigins(expansion.origins, wantOrigins) {
		t.Fatalf("origins = %+v, want %+v", expansion.origins, wantOrigins)
	}
}

func TestExpandWildcardDomainsZeroMatchCallbackAndNoValueLeak(t *testing.T) {
	entries := []string{"exact.example.com", "*.example.com"}
	actual := []string{"other.org"}
	var gotEntry, gotTotal int
	called := 0
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, func(entry, total int) string {
		called++
		gotEntry, gotTotal = entry, total
		return "custom zero match detail"
	})
	if err == nil {
		t.Fatalf("ExpandWildcardDomains returned no error for an unmatched wildcard")
	}
	if called != 1 {
		t.Fatalf("zeroMatchMessage called %d times, want 1", called)
	}
	if gotEntry != 2 || gotTotal != 2 {
		t.Fatalf("zeroMatchMessage args = (%d, %d), want (2, 2)", gotEntry, gotTotal)
	}
	if expanded != nil {
		t.Fatalf("expanded = %v, want nil", expanded)
	}
	if expansion.Active() {
		t.Fatalf("expansion is active after a failed expansion")
	}
	assertInvalidConfigError(t, err, "custom zero match detail")
	for _, banned := range []string{"*.example.com", "exact.example.com", "other.org"} {
		if strings.Contains(err.Error(), banned) {
			t.Fatalf("error leaks domain value %q: %q", banned, err.Error())
		}
	}
}

func TestExpandWildcardDomainsZeroMatchDefaultMessage(t *testing.T) {
	entries := []string{"*.example.com"}
	actual := []string{"*.example.com", "*", "a*b.example.com", "", "  ", "bad_host.example.com", "-bad.example.com", "a..example.com", "1.2.3.4", "sub.a.example.com"}
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err == nil {
		t.Fatalf("ExpandWildcardDomains returned no error for an unmatched wildcard")
	}
	if expanded != nil {
		t.Fatalf("expanded = %v, want nil", expanded)
	}
	if expansion.Active() {
		t.Fatalf("expansion is active after a failed expansion")
	}
	assertInvalidConfigError(t, err, "wildcard entry 1 of 1 matched no CDN domains in this account")
	for _, banned := range []string{"example.com", "sub.a.example.com"} {
		if strings.Contains(err.Error(), banned) {
			t.Fatalf("error leaks domain value %q: %q", banned, err.Error())
		}
	}
}

func TestExpandWildcardDomainsZeroMatchIndexAfterEarlierMatch(t *testing.T) {
	entries := []string{"*.example.com", "*.missing.com"}
	var gotEntry, gotTotal int
	_, _, err := ExpandWildcardDomains(context.Background(), entries, []string{"a.example.com"}, func(entry, total int) string {
		gotEntry, gotTotal = entry, total
		return "custom"
	})
	if err == nil {
		t.Fatalf("ExpandWildcardDomains returned no error for an unmatched wildcard")
	}
	if gotEntry != 2 || gotTotal != 2 {
		t.Fatalf("zeroMatchMessage args = (%d, %d), want (2, 2)", gotEntry, gotTotal)
	}
	assertInvalidConfigError(t, err, "custom")
}

func TestExpandWildcardDomainsSkipsInvalidActualEntries(t *testing.T) {
	entries := []string{"*.example.com"}
	actual := []string{
		"",
		"   ",
		"a.example.com",
		"A.EXAMPLE.COM.",
		"b.example.com",
		"*.example.com",
		"x*.example.com",
		"bad_host.example.com",
		"-bad.example.com",
		"bad-.example.com",
		"a..example.com",
		"1.2.3.4",
		"deep.b.example.com",
	}
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	want := []string{"a.example.com", "b.example.com"}
	if !equalStrings(expanded, want) {
		t.Fatalf("expanded = %v, want %v", expanded, want)
	}
	for i, origin := range expansion.origins {
		if origin.Entry != 1 || !origin.Wildcard {
			t.Fatalf("origins[%d] = %+v, want wildcard entry 1", i, origin)
		}
	}
}

func TestExpandWildcardDomainsExactDedupeAgainstWildcardUsesFirstSeenOrigin(t *testing.T) {
	entries := []string{"a.example.com", "*.example.com"}
	actual := []string{"b.example.com", "a.example.com"}
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	want := []string{"a.example.com", "b.example.com"}
	if !equalStrings(expanded, want) {
		t.Fatalf("expanded = %v, want %v", expanded, want)
	}
	wantOrigins := []DomainOrigin{
		{Entry: 1, Wildcard: false},
		{Entry: 2, Wildcard: true},
	}
	if !equalOrigins(expansion.origins, wantOrigins) {
		t.Fatalf("origins = %+v, want %+v", expansion.origins, wantOrigins)
	}
}

func TestExpandWildcardDomainsWildcardOnlyMatchesRemoteLiteralWildcard(t *testing.T) {
	entries := []string{"*.example.com"}
	actual := []string{"*.example.com", "a.example.com"}
	expanded, _, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	want := []string{"a.example.com"}
	if !equalStrings(expanded, want) {
		t.Fatalf("expanded = %v, want %v", expanded, want)
	}
}

func TestExpandWildcardDomainsExpansionLimitMessage(t *testing.T) {
	entries := make([]string, 0, target.MaxCDNDomains)
	for i := 0; i < target.MaxCDNDomains-1; i++ {
		entries = append(entries, fmt.Sprintf("h%03d.exact.test", i))
	}
	entries = append(entries, "*.wild.test")
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, []string{"a.wild.test", "b.wild.test"}, nil)
	if err == nil {
		t.Fatalf("ExpandWildcardDomains returned no error for %d expanded entries", target.MaxCDNDomains+1)
	}
	if expanded != nil {
		t.Fatalf("expanded = %v, want nil", expanded)
	}
	if expansion.Active() {
		t.Fatalf("expansion is active after a failed expansion")
	}
	assertInvalidConfigError(t, err,
		fmt.Sprintf("wildcard expansion produced %d CDN domains, but at most %d are allowed",
			target.MaxCDNDomains+1, target.MaxCDNDomains))
	for _, banned := range []string{"wild.test", "a.wild.test", "exact.test"} {
		if strings.Contains(err.Error(), banned) {
			t.Fatalf("error leaks domain value %q: %q", banned, err.Error())
		}
	}
}

func TestExpandWildcardDomainsExactlyMaxEntriesSucceeds(t *testing.T) {
	entries := make([]string, 0, target.MaxCDNDomains-1)
	for i := 0; i < target.MaxCDNDomains-2; i++ {
		entries = append(entries, fmt.Sprintf("h%03d.exact.test", i))
	}
	entries = append(entries, "*.wild.test")
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, []string{"a.wild.test", "b.wild.test"}, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	if len(expanded) != target.MaxCDNDomains {
		t.Fatalf("len(expanded) = %d, want %d", len(expanded), target.MaxCDNDomains)
	}
	if !expansion.Active() {
		t.Fatalf("expansion is not active")
	}
	if len(expansion.origins) != target.MaxCDNDomains || expansion.total != target.MaxCDNDomains-1 {
		t.Fatalf("origins=%d total=%d, want %d origins and %d total entries",
			len(expansion.origins), expansion.total, target.MaxCDNDomains, target.MaxCDNDomains-1)
	}
}

func TestExpansionAnnotateWildcardAndExactOrigins(t *testing.T) {
	entries := []string{"*.example.com", "exact.org", "*.sub.example.com"}
	actual := []string{"a.example.com", "b.example.com", "x.sub.example.com"}
	_, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	if !expansion.Active() {
		t.Fatalf("expansion is not active")
	}
	// Expanded list: a.example.com (w1), b.example.com (w1), exact.org (exact2), x.sub.example.com (w3).
	cases := []struct {
		index   int
		wantMsg string
	}{
		{index: 0, wantMsg: "rejected (expanded from wildcard entry 1 of 3)"},
		{index: 1, wantMsg: "rejected (expanded from wildcard entry 1 of 3)"},
		{index: 2, wantMsg: "rejected (config entry 2 of 3)"},
		{index: 3, wantMsg: "rejected (expanded from wildcard entry 3 of 3)"},
	}
	for _, tc := range cases {
		original := sdk.InvalidConfig(target.FieldCDNDomain, "rejected")
		annotated := expansion.Annotate(original, tc.index)
		if annotated == nil {
			t.Fatalf("Annotate(index=%d) returned nil", tc.index)
		}
		if annotated == error(original) {
			t.Fatalf("Annotate(index=%d) returned the original error unchanged", tc.index)
		}
		var rpcErr *protocol.Error
		if !errors.As(annotated, &rpcErr) {
			t.Fatalf("Annotate(index=%d) returned %T, want *protocol.Error", tc.index, annotated)
		}
		if rpcErr.Code != protocol.CodeInvalidConfig {
			t.Fatalf("Annotate(index=%d) code = %d, want %d", tc.index, rpcErr.Code, protocol.CodeInvalidConfig)
		}
		data, ok := rpcErr.Data.(protocol.InvalidConfigData)
		if !ok || data.Field != target.FieldCDNDomain {
			t.Fatalf("Annotate(index=%d) data = %#v, want cdn_domain", tc.index, rpcErr.Data)
		}
		if rpcErr.Message != tc.wantMsg {
			t.Fatalf("Annotate(index=%d) message = %q, want %q", tc.index, rpcErr.Message, tc.wantMsg)
		}
		if original.Message != "rejected" {
			t.Fatalf("Annotate mutated the original error message: %q", original.Message)
		}
		for _, banned := range []string{"example.com", "exact.org"} {
			if strings.Contains(rpcErr.Message, banned) {
				t.Fatalf("Annotate(index=%d) leaks domain value %q: %q", tc.index, banned, rpcErr.Message)
			}
		}
	}
}

func TestExpansionAnnotateExactEntryShiftedPosition(t *testing.T) {
	entries := []string{"first.exact.test", "*.example.com", "last.exact.test"}
	actual := []string{"a.example.com", "b.example.com"}
	expanded, expansion, err := ExpandWildcardDomains(context.Background(), entries, actual, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	want := []string{"first.exact.test", "a.example.com", "b.example.com", "last.exact.test"}
	if !equalStrings(expanded, want) {
		t.Fatalf("expanded = %v, want %v", expanded, want)
	}
	annotated := expansion.Annotate(sdk.InvalidConfig(target.FieldCDNDomain, "rejected"), 3)
	var rpcErr *protocol.Error
	if !errors.As(annotated, &rpcErr) {
		t.Fatalf("Annotate returned %T, want *protocol.Error", annotated)
	}
	if rpcErr.Message != "rejected (config entry 3 of 3)" {
		t.Fatalf("message = %q, want %q", rpcErr.Message, "rejected (config entry 3 of 3)")
	}
}

func TestExpansionAnnotateIgnoresOtherErrors(t *testing.T) {
	entries := []string{"*.example.com"}
	_, expansion, err := ExpandWildcardDomains(context.Background(), entries, []string{"a.example.com"}, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	cases := []struct {
		name string
		err  error
	}{
		{name: "nil", err: nil},
		{name: "credential field", err: sdk.InvalidConfig(target.FieldAccessKeyID, "bad key")},
		{name: "secret field", err: sdk.InvalidConfig(target.FieldAccessKeySecret, "bad secret")},
		{name: "empty field", err: sdk.InvalidConfig("", "missing field")},
		{name: "wrong data type", err: sdk.NewError(protocol.CodeInvalidConfig, "bad data", "not-invalid-config-data")},
		{name: "internal error", err: sdk.Internal("boom")},
		{name: "invalid params", err: sdk.InvalidParams("params")},
		{name: "plain error", err: errors.New("plain")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := expansion.Annotate(tc.err, 0)
			if got != tc.err {
				t.Fatalf("Annotate changed the error: got %v, want original %v", got, tc.err)
			}
		})
	}
}

func TestExpansionAnnotateWrappedInvalidConfig(t *testing.T) {
	entries := []string{"*.example.com"}
	_, expansion, err := ExpandWildcardDomains(context.Background(), entries, []string{"a.example.com"}, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	inner := sdk.InvalidConfig(target.FieldCDNDomain, "rejected")
	wrapped := fmt.Errorf("outer: %w", inner)
	got := expansion.Annotate(wrapped, 0)
	var rpcErr *protocol.Error
	if !errors.As(got, &rpcErr) {
		t.Fatalf("Annotate wrapped error = %T, want *protocol.Error", got)
	}
	if rpcErr.Message != "rejected (expanded from wildcard entry 1 of 1)" {
		t.Fatalf("message = %q, want annotated detail", rpcErr.Message)
	}
}

func TestExpansionAnnotateOutOfRangeIndex(t *testing.T) {
	entries := []string{"*.example.com"}
	_, expansion, err := ExpandWildcardDomains(context.Background(), entries, []string{"a.example.com"}, nil)
	if err != nil {
		t.Fatalf("ExpandWildcardDomains returned error: %v", err)
	}
	for _, index := range []int{-1, 1, 99} {
		original := sdk.InvalidConfig(target.FieldCDNDomain, "rejected")
		if got := expansion.Annotate(original, index); got != error(original) {
			t.Fatalf("Annotate(index=%d) changed the error: %v", index, got)
		}
	}
}

func TestExpansionZeroValueIsInactiveAndNoOp(t *testing.T) {
	var zero Expansion
	if zero.Active() {
		t.Fatalf("zero Expansion.Active() = true")
	}
	original := sdk.InvalidConfig(target.FieldCDNDomain, "rejected")
	if got := zero.Annotate(original, 0); got != error(original) {
		t.Fatalf("zero Expansion.Annotate changed the error: %v", got)
	}
	if got := zero.Annotate(nil, 0); got != nil {
		t.Fatalf("zero Expansion.Annotate(nil) = %v, want nil", got)
	}
}

func TestExpandWildcardDomainsCanceledContext(t *testing.T) {
	cases := []struct {
		name    string
		entries []string
	}{
		{name: "wildcard entries", entries: []string{"*.example.com"}},
		{name: "exact entries", entries: []string{"a.example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			called := false
			expanded, expansion, err := ExpandWildcardDomains(ctx, tc.entries, []string{"a.example.com"}, func(int, int) string {
				called = true
				return "must not be called"
			})
			if !errors.Is(err, ErrDeployCanceled) {
				t.Fatalf("error = %v, want ErrDeployCanceled", err)
			}
			if expanded != nil {
				t.Fatalf("expanded = %v, want nil", expanded)
			}
			if expansion.Active() {
				t.Fatalf("expansion is active after a canceled expansion")
			}
			if called {
				t.Fatalf("zeroMatchMessage was called for a canceled context")
			}
		})
	}
}

func TestExpandWildcardDomainsCancelsDuringMatching(t *testing.T) {
	cases := []struct {
		name      string
		actualLen int
		remaining int32
	}{
		// One initial check, then candidate checks at indexes 0, 256 and 512.
		{name: "candidate normalization", actualLen: 600, remaining: 4},
		// Initial check, candidate checks at 0 and 256, entry check, then match
		// checks at indexes 0 and 256.
		{name: "wildcard match loop", actualLen: 300, remaining: 6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actual := make([]string, tc.actualLen)
			for i := range actual {
				actual[i] = fmt.Sprintf("d%03d.example.com", i)
			}
			ctx := &wildcardStepCancelContext{Context: context.Background(), remaining: tc.remaining}
			expanded, expansion, err := ExpandWildcardDomains(ctx, []string{"*.example.com"}, actual, nil)
			if !errors.Is(err, ErrDeployCanceled) {
				t.Fatalf("error = %v, want ErrDeployCanceled", err)
			}
			if expanded != nil {
				t.Fatalf("expanded = %v, want nil", expanded)
			}
			if expansion.Active() {
				t.Fatalf("expansion is active after a canceled expansion")
			}
		})
	}
}

// wildcardStepCancelContext reports context.Canceled after a fixed number of
// Err calls so a test can stop ExpandWildcardDomains inside its match loops.
type wildcardStepCancelContext struct {
	context.Context
	remaining int32
}

func (c *wildcardStepCancelContext) Err() error {
	c.remaining--
	if c.remaining <= 0 {
		return context.Canceled
	}
	return nil
}

func assertInvalidConfigError(t *testing.T, err error, wantMessage string) {
	t.Helper()
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("error = %T %v, want *protocol.Error", err, err)
	}
	if rpcErr.Code != protocol.CodeInvalidConfig {
		t.Fatalf("code = %d, want %d", rpcErr.Code, protocol.CodeInvalidConfig)
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != target.FieldCDNDomain {
		t.Fatalf("data = %#v, want cdn_domain", rpcErr.Data)
	}
	if rpcErr.Message != wantMessage {
		t.Fatalf("message = %q, want %q", rpcErr.Message, wantMessage)
	}
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func equalOrigins(got, want []DomainOrigin) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
