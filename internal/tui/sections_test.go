package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"github.com/phspagiari/onair/internal/rows"
)

func testSections() []rows.Section {
	r := func(label string, rest ...string) rows.Row {
		return rows.Row{Marker: rows.MarkerOn, Cells: append([]string{label}, rest...)}
	}
	return []rows.Section{
		{Title: "ONE", Rows: []rows.Row{r("a", "alpha", "first"), r("b", "beta", "second")}},
		{Title: "TWO", Rows: []rows.Row{r("c", "gamma")}},
		{Title: "THREE", Rows: []rows.Row{r("d"), r("e", "epsilon", "last")}},
	}
}

// flat index of testSections: 0 ONE, 1 a, 2 b, 3 TWO, 4 c, 5 THREE, 6 d, 7 e.

func TestFlattenKeepsTitlesAndRowsInOrder(t *testing.T) {
	items := flatten(testSections())
	if len(items) != 8 {
		t.Fatalf("%d items, want 8", len(items))
	}
	for i, wantTitle := range map[int]bool{0: true, 1: false, 3: true, 4: false, 5: true, 7: false} {
		if items[i].isTitle() != wantTitle {
			t.Errorf("item %d isTitle = %v, want %v", i, items[i].isTitle(), wantTitle)
		}
	}
}

func TestSelectionSkipsTitles(t *testing.T) {
	items := flatten(testSections())
	down := []int{1, 2, 4, 6, 7}
	sel := selectableFrom(items, 0)
	for i, want := range down {
		if i > 0 {
			sel = moveSel(items, sel, 1)
		}
		if sel != want {
			t.Fatalf("down step %d: sel = %d, want %d", i, sel, want)
		}
	}
	for i := len(down) - 2; i >= 0; i-- {
		sel = moveSel(items, sel, -1)
		if sel != down[i] {
			t.Fatalf("up to %d: sel = %d", down[i], sel)
		}
	}
}

func TestSelectionClamps(t *testing.T) {
	items := flatten(testSections())
	if got := moveSel(items, 1, -1); got != 1 {
		t.Errorf("up at the top: %d, want 1", got)
	}
	if got := moveSel(items, 7, 1); got != 7 {
		t.Errorf("down at the bottom: %d, want 7", got)
	}
	for sel, want := range map[int]int{-3: 1, 0: 1, 3: 4, 5: 6, 7: 7, 99: 7} {
		if got := selectableFrom(items, sel); got != want {
			t.Errorf("selectableFrom(%d) = %d, want %d", sel, got, want)
		}
	}
	if got := selectableFrom(nil, 4); got != 0 {
		t.Errorf("an empty list selects %d, want 0", got)
	}
	if got := selectableFrom(flatten([]rows.Section{{Title: "ONLY"}}), 0); got != 0 {
		t.Errorf("a list of titles selects %d, want 0", got)
	}
}

func TestScrollKeepsSelectionVisible(t *testing.T) {
	items := flatten(testSections())
	const vis = 3
	top := 0
	for _, sel := range []int{1, 2, 4, 6, 7, 6, 4, 2, 1} {
		top = scrollTop(items, sel, top, vis)
		if sel < top || sel >= top+vis {
			t.Fatalf("sel %d outside the window [%d,%d)", sel, top, top+vis)
		}
		if top < 0 || top > len(items)-vis {
			t.Fatalf("top %d out of range", top)
		}
	}
}

func TestScrollShowsTheTitleOfASectionsFirstRow(t *testing.T) {
	items := flatten(testSections())
	// Moving up onto the first row of TWO, with the window starting at that row.
	if got := scrollTop(items, 4, 4, 3); got != 3 {
		t.Errorf("top = %d, want 3 so that the title TWO shows with its row", got)
	}
	// With one visible line the selection wins over the title.
	if got := scrollTop(items, 4, 4, 1); got != 4 {
		t.Errorf("top = %d, want 4", got)
	}
}

func TestIndicator(t *testing.T) {
	items := flatten(testSections())
	if got := indicator(items, 0, 8); got != "" {
		t.Errorf("everything fits: %q", got)
	}
	if got := indicator(items, 0, 5); got != "1-5 of 8" {
		t.Errorf("indicator = %q", got)
	}
	if got := indicator(items, 3, 5); got != "4-8 of 8" {
		t.Errorf("indicator = %q", got)
	}
}

func TestSectionLinesAlignAndMark(t *testing.T) {
	items := flatten(testSections())
	got := sectionLines(items, 2, 0, 8, 60)
	want := []string{
		"ONE",
		"  ● a  alpha  first",
		"› ● b  beta   second",
		"TWO",
		"  ● c  gamma",
		"THREE",
		"  ● d",
		"  ● e  epsilon  last",
	}
	for i := range want {
		if strings.TrimRight(got[i], " ") != want[i] {
			t.Errorf("line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSectionLinesWindow(t *testing.T) {
	items := flatten(testSections())
	got := sectionLines(items, 4, 3, 3, 60)
	if len(got) != 3 || got[0] != "TWO" || !strings.HasPrefix(got[1], "› ") || got[2] != "THREE" {
		t.Errorf("window = %q", got)
	}
}

func TestSectionLinesTruncateCellsWithAnEllipsis(t *testing.T) {
	long := strings.Repeat("x", 200)
	secs := []rows.Section{{Title: "S", Rows: []rows.Row{
		{Marker: rows.MarkerOn, Cells: []string{"label", long, long}},
		{Cells: []string{long}},
		{Marker: rows.MarkerUnknown, Cells: []string{"label", long}},
	}}}
	for _, iw := range []int{20, 36, 60, 120} {
		for i, l := range sectionLines(flatten(secs), 1, 0, 4, iw) {
			if w := lipgloss.Width(l); w > iw {
				t.Errorf("iw %d line %d is %d wide: %q", iw, i, w, l)
			}
			if i > 0 && !strings.HasSuffix(strings.TrimRight(l, " "), "…") {
				t.Errorf("iw %d line %d is not cut with an ellipsis: %q", iw, i, l)
			}
		}
	}
}

// Widths belong to a section: one long cell in one section must not widen the
// columns of another.
func TestColumnsAreMeasuredPerSection(t *testing.T) {
	longID := strings.Repeat("com.example.long.bundle.id.", 3) // 81 columns
	secs := []rows.Section{
		{Title: "PATH", Rows: []rows.Row{
			{Marker: rows.MarkerOn, Cells: []string{"Network ext", longID, "activated enabled"}},
			{Marker: rows.MarkerOn, Cells: []string{"Network ext", "com.example.b", "activated enabled"}},
		}},
		{Title: "TRUST", Rows: []rows.Row{
			{Marker: rows.MarkerOn, Cells: []string{"Extra CA", "ca.office.example.com", "Example Corp  expires 2033-06-30"}},
			{Marker: rows.MarkerOn, Cells: []string{"Extra CA", "ca.other.example.com", "Example Corp  expires 2028-11-30"}},
		}},
	}
	items := flatten(secs)
	lines := sectionLines(items, 1, 0, len(items), 100-boxBorder)
	for _, want := range []string{"expires 2033-06-30", "expires 2028-11-30"} {
		if !strings.Contains(strings.Join(lines, "\n"), want) {
			t.Errorf("the third cell %q was cut:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// The long bundle id is the cell that gives way, and it is cut with an ellipsis.
	if !strings.Contains(lines[1], "…") || !strings.Contains(lines[1], "activated enabled") {
		t.Errorf("long cell row = %q", lines[1])
	}
	// A short section is not padded to the long one's width.
	if i := strings.Index(lines[4], "Example Corp"); i < 0 || i > 50 {
		t.Errorf("TRUST third column starts at %d (%q): it took the width of the other section", i, lines[4])
	}
	// Within a section the cells line up.
	if strings.Index(lines[4], "Example Corp") != strings.Index(lines[5], "Example Corp") {
		t.Errorf("rows of one section do not line up:\n%q\n%q", lines[4], lines[5])
	}
}

func TestThirdColumnIsCappedAtFortyPercent(t *testing.T) {
	long := strings.Repeat("y", 200)
	secs := []rows.Section{{Title: "S", Rows: []rows.Row{{Cells: []string{"label", "mid", long}}}}}
	line := sectionLines(flatten(secs), 1, 0, 2, 100-boxBorder)[1]
	if n := strings.Count(line, "y"); n < 20 || !strings.HasSuffix(strings.TrimRight(line, " "), "…") {
		t.Errorf("third cell = %d y's in %q", n, line)
	}
	// A middle cell too long to fit gives way before the third one does.
	secs[0].Rows[0].Cells = []string{"label", long, "expires 2033-06-30"}
	line = sectionLines(flatten(secs), 1, 0, 2, 100-boxBorder)[1]
	if !strings.Contains(line, "expires 2033-06-30") || !strings.Contains(line, "…") {
		t.Errorf("middle cell must be the one cut: %q", line)
	}
}

func TestSectionLinesAnyWidth(t *testing.T) {
	items := flatten(testSections())
	for iw := 1; iw <= 120; iw++ {
		for i, l := range sectionLines(items, 4, 0, len(items), iw) {
			if w := lipgloss.Width(l); w > iw {
				t.Fatalf("iw %d line %d is %d wide: %q", iw, i, w, l)
			}
		}
	}
}

func TestSectionLinesLendUnusedRightColumnToLongID(t *testing.T) {
	const id = "com.example.network.extension.provider"
	items := flatten([]rows.Section{{Title: "IN THE PATH", Rows: []rows.Row{
		{Cells: []string{"VPN", "Example", "A long third cell that may be clipped"}},
		{Cells: []string{"Extension", id, "on"}},
	}}})
	const width = 58
	lines := sectionLines(items, 2, 0, len(items), width)
	if !strings.Contains(lines[2], id+"  on") {
		t.Errorf("extension line does not use its spare width: %q", lines[2])
	}
	for _, line := range lines {
		if got := lipgloss.Width(line); got > width {
			t.Errorf("line is %d columns, want at most %d: %q", got, width, line)
		}
	}
}
