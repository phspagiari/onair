// Package status renders a model.Snapshot for `onair status`, as text or JSON.
package status

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phspagiari/onair/internal/format"
	"github.com/phspagiari/onair/internal/model"
	"github.com/phspagiari/onair/internal/rows"
)

const (
	markerOn      = "●"
	markerOff     = "○"
	markerUnknown = "?"
)

// clean makes a string that did not originate in this program safe to print: names,
// bundle ids, sites, commands, hosts and error text all pass through it before they are
// laid out, so one value cannot start a line of its own or move the cursor.
func clean(s string) string { return format.Clean(s) }

// Text writes the human-readable snapshot. now is the reference time for hold ages.
//
// Values are cleaned where they enter a line, and the finished text is cleaned once
// more line by line as a backstop, so nothing a terminal would act on can reach w.
func Text(w io.Writer, s model.Snapshot, now time.Time) error {
	return writeText(w, s, nil, now)
}

// TextApp is Text followed by the APP section for one application: the only place its
// flows, aggregated, are printed.
func TextApp(w io.Writer, s model.Snapshot, a model.AppExposure, now time.Time) error {
	return writeText(w, s, &a, now)
}

func writeText(w io.Writer, s model.Snapshot, app *model.AppExposure, now time.Time) error {
	var b strings.Builder
	fmt.Fprintf(&b, "onair · %s · %s\n", clean(s.Host), s.TakenAt.Format("2006-01-02 15:04:05"))

	b.WriteString("\nSENSORS\n")
	writeSensors(&b, s.Sensors, now, s.TakenAt.Location())

	b.WriteString("\nSHARING\n")
	writeServices(&b, s.Services)

	b.WriteString("\nLISTENERS")
	if !s.ListenersComplete {
		b.WriteString("  (own processes only; run with sudo to see all)")
	}
	b.WriteString("\n")
	writeListeners(&b, s)

	b.WriteString("\nNETWORK\n")
	writeNetwork(&b, s)

	b.WriteString("\nDEVICE\n")
	writeDevice(&b, s)

	b.WriteString("\nBROWSER\n")
	writeBrowser(&b, s)

	if app != nil {
		b.WriteString("\nAPP\n")
		writeApp(&b, *app, s.TakenAt.Location())
	}

	_, err := io.WriteString(w, cleanLines(b.String()))
	return err
}

// cleanLines cleans each line of text and keeps the line breaks.
func cleanLines(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = format.Clean(l)
	}
	return strings.Join(lines, "\n")
}

// JSON writes the snapshot with two-space indentation and a trailing newline. Values
// are written as read: the encoder escapes the C0 controls and replaces invalid UTF-8,
// and DEL and the C1 controls (U+007F to U+009F, which it would write raw and some
// terminals act on) are escaped here, so the decoded values are unchanged.
func JSON(w io.Writer, s model.Snapshot) error {
	return encode(w, s)
}

// JSONApp is JSON with one more top-level key, "app": the application's exposure. Its
// flows are the only ones the JSON ever holds, aggregated and without addresses.
func JSONApp(w io.Writer, s model.Snapshot, a model.AppExposure) error {
	return encode(w, struct {
		model.Snapshot
		App model.AppExposure `json:"app"`
	}{s, a})
}

func encode(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	out := buf.Bytes()
	for r := rune(0x7f); r <= 0x9f; r++ {
		out = bytes.ReplaceAll(out, []byte(string(r)), []byte(fmt.Sprintf(`\u%04x`, r)))
	}
	_, err := w.Write(out)
	return err
}

func writeSensors(b *strings.Builder, st model.SensorState, now time.Time, loc *time.Location) {
	if !st.Known {
		line := "  " + markerUnknown + " unknown"
		if st.Err != "" {
			line += "  (" + clean(st.Err) + ")"
		}
		b.WriteString(line + "\n")
	} else {
		writeSensorRows(b, st, now, loc)
	}
	if st.FormatFailures > 0 {
		fmt.Fprintf(b, "  ! log format changed? (%d unparsed lines)\n", st.FormatFailures)
	}
	if st.PIDsErr != "" {
		first, _, _ := strings.Cut(st.PIDsErr, "\n")
		fmt.Fprintf(b, "  ! process list unavailable (%s)\n", clean(strings.TrimSpace(first)))
	}
}

func writeSensorRows(b *strings.Builder, st model.SensorState, now time.Time, loc *time.Location) {
	type row struct{ label, name, age, bundle, pids, via string }
	var held []row
	for _, h := range st.Active {
		pids := format.PIDs(h.PIDs, h.HolderPID)
		switch {
		case format.BundleIDUnusual(h.BundleID):
			pids = format.NotLookedUp
		case st.PIDsErr != "":
			pids = "pids unknown"
		}
		via := ""
		if text := format.ViaText(h.Via, loc, now); text != "" {
			via = "  via " + text
		}
		held = append(held, row{clean(h.Kind.Label()), clean(h.Name), format.HoldAge(h, now), clean(h.BundleID), pids, via})
	}
	nActive := len(held)
	for _, k := range model.KnownKinds {
		if !slices.ContainsFunc(st.Active, func(h model.Hold) bool { return h.Kind == k }) {
			held = append(held, row{label: k.Label()})
		}
	}

	var wLabel, wName, wAge, wBundle int
	for _, r := range held {
		wLabel = max(wLabel, width(r.label))
		wName = max(wName, width(r.name))
		wAge = max(wAge, width(r.age))
		wBundle = max(wBundle, width(r.bundle))
	}
	for i, r := range held {
		if i >= nActive {
			writeLine(b, "  "+markerOff+" "+padRight(r.label, wLabel)+"  —")
			continue
		}
		writeLine(b, "  "+markerOn+" "+padRight(r.label, wLabel)+"  "+padRight(r.name, wName)+"  "+
			padLeft(r.age, wAge)+"  "+padRight(r.bundle, wBundle)+"  "+r.pids+r.via)
	}
}

func writeServices(b *strings.Builder, svcs []model.Service) {
	var wLabel int
	for _, s := range svcs {
		wLabel = max(wLabel, width(clean(s.Label)))
	}
	for _, s := range svcs {
		marker := markerUnknown
		switch s.State {
		case model.On:
			marker = markerOn
		case model.Off:
			marker = markerOff
		}
		state := format.ServiceState(s)
		if s.Err != "" {
			state += "  (" + s.Err + ")"
		}
		writeLine(b, "  "+marker+" "+padRight(clean(s.Label), wLabel)+"  "+clean(state))
	}
}

func writeListeners(b *strings.Builder, s model.Snapshot) {
	if s.ListenersErr != "" {
		writeLine(b, "  "+markerUnknown+" unknown  ("+clean(s.ListenersErr)+")")
		return
	}
	if len(s.Listeners) == 0 {
		b.WriteString("  none\n")
		return
	}
	const wPort = 5 // widest TCP port, 65535
	var wBind, wCmd, wPID int
	for _, l := range s.Listeners {
		wBind = max(wBind, width(clean(l.Bind)))
		wCmd = max(wCmd, width(clean(l.Command)))
		wPID = max(wPID, width(strconv.Itoa(l.PID)))
	}
	for _, l := range s.Listeners {
		writeLine(b, "  "+padLeft(strconv.Itoa(l.Port), wPort)+"  "+padRight(clean(l.Bind), wBind)+"  "+
			padRight(clean(l.Command), wCmd)+"  "+padLeft(strconv.Itoa(l.PID), wPID)+"  "+clean(l.User))
	}
}

// line is one row of the NETWORK, DEVICE or BROWSER block. Rows of one group align their
// middle columns with each other.
type line struct {
	marker string
	cells  []string
	group  string
}

// writeNetwork prints every row of rows.Network under one heading. The TLS check hint
// belongs to this command, so it is added here and not in rows.
func writeNetwork(b *strings.Builder, s model.Snapshot) {
	var lines []line
	for _, sec := range rows.Network(s.Network, s.TakenAt.Location(), s.Management) {
		for i, r := range sec.Rows {
			cells := slices.Clone(r.Cells)
			group := cells[0]
			if sec.Title == rows.TitleTLS {
				if s.Network.TLSCheckedAt == nil {
					cells[len(cells)-1] += " (use --tls)"
				}
				if i > 0 { // the hosts are one table, whatever their names
					group = sec.Title
				}
			}
			lines = append(lines, line{r.Marker, cells, group})
		}
	}
	writeBlock(b, lines)
}

// writeApp prints rows.App under one heading: the summary first, one sentence per line
// (a sentence is not a label and must not widen the label column), then every other row
// as one block. As in NETWORK, the TLS rows say how to run the check when it has not run.
func writeApp(b *strings.Builder, a model.AppExposure, loc *time.Location) {
	var lines []line
	for _, sec := range rows.App(a, loc) {
		if sec.Title == rows.TitleAppSummary {
			for _, r := range sec.Rows {
				marker := r.Marker
				if marker == "" {
					marker = " "
				}
				writeLine(b, "  "+marker+" "+strings.Join(r.Cells, "  "))
			}
			continue
		}
		for i, r := range sec.Rows {
			cells := slices.Clone(r.Cells)
			group := cells[0]
			if sec.Title == rows.TitleTLS {
				if a.TLSCheckedAt == nil {
					cells[len(cells)-1] += " (use --tls)"
				}
				if i > 0 {
					group = sec.Title
				}
			}
			lines = append(lines, line{r.Marker, cells, group})
		}
	}
	writeBlock(b, lines)
}

// writeDevice prints the enrollment row, the profile and domain counts, and the system
// extensions the Network view does not show. The per-profile and per-domain rows are for
// the live view.
func writeDevice(b *strings.Builder, s model.Snapshot) {
	var rs []rows.Row
	for _, sec := range rows.Device(s.Management, s.Network) {
		switch sec.Title {
		case rows.TitleProfiles:
			rs = append(rs, rows.ProfilesSummary(s.Management)...)
		case rows.TitleDomains:
			rs = append(rs, rows.DomainsSummary(s.Management)...)
		default:
			rs = append(rs, sec.Rows...)
		}
	}
	writeRows(b, rs)
}

// writeBrowser prints every row of rows.Browser under one heading.
func writeBrowser(b *strings.Builder, s model.Snapshot) {
	var rs []rows.Row
	for _, sec := range rows.Browser(s.Management) {
		rs = append(rs, sec.Rows...)
	}
	writeRows(b, rs)
}

// writeRows prints rows as one block, each row aligned with the rows of its own label.
func writeRows(b *strings.Builder, rs []rows.Row) {
	lines := make([]line, len(rs))
	for i, r := range rs {
		lines[i] = line{r.Marker, r.Cells, r.Cells[0]}
	}
	writeBlock(b, lines)
}

// writeBlock prints lines as "  <marker> <label>  <cell>  <cell>". The label column is as
// wide as the widest label of the block; every other column except the last is as wide
// as the widest cell in its group, so a lone row keeps single-space-pair separators.
func writeBlock(b *strings.Builder, lines []line) {
	// TLS result rows carry a host name as their label. They are padded among
	// themselves, so a long host does not widen every other row of the block.
	wLabel, wTLS := 0, 0
	wCell := map[string][]int{}
	for _, l := range lines {
		if l.group == rows.TitleTLS {
			wTLS = max(wTLS, width(l.cells[0]))
		} else {
			wLabel = max(wLabel, width(l.cells[0]))
		}
		for i := 1; i < len(l.cells)-1; i++ { // the last cell is never padded
			for len(wCell[l.group]) <= i {
				wCell[l.group] = append(wCell[l.group], 0)
			}
			wCell[l.group][i] = max(wCell[l.group][i], width(l.cells[i]))
		}
	}
	for _, l := range lines {
		marker := l.marker
		if marker == "" {
			marker = " "
		}
		w := wLabel
		if l.group == rows.TitleTLS {
			w = wTLS
		}
		out := "  " + marker + " " + padRight(l.cells[0], w)
		for i := 1; i < len(l.cells); i++ {
			cell := l.cells[i]
			if i < len(l.cells)-1 {
				cell = padRight(cell, wCell[l.group][i])
			}
			out += "  " + cell
		}
		writeLine(b, out)
	}
}

// writeLine writes line without trailing padding.
func writeLine(b *strings.Builder, line string) {
	b.WriteString(strings.TrimRight(line, " ") + "\n")
}

func width(s string) int { return utf8.RuneCountInString(s) }

func padRight(s string, w int) string {
	return s + strings.Repeat(" ", max(w-width(s), 0))
}

func padLeft(s string, w int) string {
	return strings.Repeat(" ", max(w-width(s), 0)) + s
}
