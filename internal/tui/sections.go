package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/phspagiari/onair/internal/rows"
)

// The section list is the body of the Network and Management views: one scrollable
// panel of titled groups of rows. A flat index runs over every line, titles included;
// the selection only ever rests on a row.

const (
	cursorW    = 2  // the cursor slot in front of every line
	markerW    = 2  // the marker and the space after it
	cellGap    = 2  // columns between cells
	minMiddleW = 6  // the middle column keeps this much before the third one gives way
	minLabelW  = 8  // the label column is never held below this
	lastShare  = 40 // percent of the row the third column may take
)

// item is one line of the list: a section title, or a row.
type item struct {
	title string // set on a title, which cannot be selected
	row   rows.Row
}

func (it item) isTitle() bool { return it.title != "" }

// flatten lists every title and row in order.
func flatten(secs []rows.Section) []item {
	var out []item
	for _, s := range secs {
		out = append(out, item{title: s.Title})
		for _, r := range s.Rows {
			out = append(out, item{row: r})
		}
	}
	return out
}

// selectableFrom is the first row at or after i, else the last row before it, else 0.
func selectableFrom(items []item, i int) int {
	i = min(max(i, 0), max(len(items)-1, 0))
	for j := i; j < len(items); j++ {
		if !items[j].isTitle() {
			return j
		}
	}
	for j := i; j >= 0; j-- {
		if j < len(items) && !items[j].isTitle() {
			return j
		}
	}
	return 0
}

// moveSel moves the selection by one row in direction dir (-1 or 1), over titles. At
// either end it stays where it is.
func moveSel(items []item, sel, dir int) int {
	for i := sel + dir; i >= 0 && i < len(items); i += dir {
		if !items[i].isTitle() {
			return i
		}
	}
	return sel
}

// scrollTop returns the first visible line: top moved just enough to show sel, and
// when sel is the first row of a section and there is room, its title as well.
func scrollTop(items []item, sel, top, vis int) int {
	vis = max(vis, 1)
	top = min(top, sel)
	top = max(top, sel-vis+1)
	if vis >= 2 && top == sel && sel > 0 && items[sel-1].isTitle() {
		top = sel - 1
	}
	return min(max(top, 0), max(len(items)-vis, 0))
}

// indicator is "a-b of N" when the list is clipped, else "".
func indicator(items []item, top, vis int) string {
	if len(items) <= vis {
		return ""
	}
	return fmt.Sprintf("%d-%d of %d", top+1, min(top+vis, len(items)), len(items))
}

// columns are the widths of the first two cells of one section; the third cell takes
// what is left of the line.
type columns struct{ label, middle int }

// measure returns the columns of every item, measured per section: one long cell must
// not widen the columns of another section. Within a section the label column is the
// widest first cell (held to a third of the line), the third column is the widest
// third cell (held to lastShare percent), and the middle column gets what is left, so
// the middle cell is the first to be cut. A row with one cell takes the whole line and
// is left out of the measure; the middle and third columns count only rows that have them.
func measure(items []item, avail int) []columns {
	out := make([]columns, len(items))
	for start := 0; start < len(items); {
		end := start + 1
		for end < len(items) && !items[end].isTitle() {
			end++
		}
		c := sectionColumns(items[start:end], avail)
		for i := start; i < end; i++ {
			out[i] = c
		}
		start = end
	}
	return out
}

func sectionColumns(items []item, avail int) columns {
	var c columns
	var middle, last int // the widest middle and third cells
	for _, it := range items {
		n := len(it.row.Cells)
		if it.isTitle() || n < 2 {
			continue
		}
		c.label = max(c.label, lipgloss.Width(it.row.Cells[0]))
		if n >= 3 {
			middle = max(middle, lipgloss.Width(it.row.Cells[1]))
			last = max(last, lipgloss.Width(it.row.Cells[2]))
		}
	}
	c.label = min(c.label, max(avail/3, minLabelW))
	if middle == 0 {
		return c
	}
	last = min(last, avail*lastShare/100)
	room := avail - c.label - 2*cellGap // for the middle and the third column
	c.middle = min(middle, room-last)
	if c.middle < minMiddleW { // the third column gives way too, but only down to what the middle needs
		c.middle = min(middle, minMiddleW)
	}
	return c
}

// body lays the cells out in the columns. Every cell is truncated; nothing wraps.
func (c columns) body(cells []string, avail int) string {
	switch len(cells) {
	case 0:
		return ""
	case 1:
		return trunc(cells[0], avail)
	case 2:
		return pr(cells[0], c.label) + strings.Repeat(" ", cellGap) + trunc(cells[1], avail-c.label-cellGap)
	}
	last := strings.Join(cells[2:], "  ")
	rest := avail - c.label - c.middle - 2*cellGap
	// Keep the section's alignment unless the middle cell needs unused space on this row.
	spare := max(rest-lipgloss.Width(last), 0)
	borrow := min(max(lipgloss.Width(cells[1])-c.middle, 0), spare)
	return pr(cells[0], c.label) + strings.Repeat(" ", cellGap) + pr(cells[1], c.middle+borrow) +
		strings.Repeat(" ", cellGap) + trunc(last, rest-borrow)
}

// sectionLines renders the visible window of the list, vis lines from top, each at most
// iw columns wide.
func sectionLines(items []item, sel, top, vis, iw int) []string {
	avail := max(iw-cursorW-markerW, 1)
	cols := measure(items, avail)
	end := min(top+vis, len(items))
	out := make([]string, 0, vis)
	for i := top; i < end; i++ {
		it := items[i]
		if it.isTitle() {
			out = append(out, styleBold.Render(trunc(it.title, iw)))
			continue
		}
		out = append(out, trunc(row(i == sel, markerCell(it.row.Marker)+" "+rowBody(cols[i], it.row, avail)), iw))
	}
	return out
}

// rowBody is the row's text, dim when its source could not be read.
func rowBody(cols columns, r rows.Row, avail int) string {
	text := cols.body(r.Cells, avail)
	if r.Marker == rows.MarkerUnknown {
		return styleDim.Render(text)
	}
	return text
}

// markerCell is the one-column marker, or a space for a row without one.
func markerCell(marker string) string {
	switch marker {
	case rows.MarkerOn:
		return styleWarn.Render(marker)
	case rows.MarkerOff, rows.MarkerUnknown:
		return styleDim.Render(marker)
	}
	return " "
}
