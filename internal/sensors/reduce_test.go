package sensors

import (
	"fmt"
	"testing"
	"time"

	"github.com/phspagiari/onair/internal/model"
)

var (
	entX = Entry{model.KindCamera, "X", "x.x"}
	entG = Entry{model.KindMic, "G", "g.g"}
)

// at returns base + n seconds.
func at(n int) time.Time { return base.Add(time.Duration(n) * time.Second) }

func evAt(n int, entries ...Entry) Event {
	return Event{At: at(n), Message: fmt.Sprintf("m%d", n), Entries: entries}
}

func mustHold(t *testing.T, st model.SensorState, i int, kind model.Kind, id string, since time.Time, known bool) {
	t.Helper()
	if i >= len(st.Active) {
		t.Fatalf("Active has %d holds, want index %d: %+v", len(st.Active), i, st.Active)
	}
	h := st.Active[i]
	if h.Kind != kind || h.BundleID != id || !h.Since.Equal(since) || h.SinceKnown != known {
		t.Errorf("Active[%d] = %+v; want %s/%s since %v known=%v", i, h, kind, id, since, known)
	}
	if h.PIDs != nil {
		t.Errorf("Active[%d].PIDs = %v, want nil", i, h.PIDs)
	}
}

func mustInterval(t *testing.T, st model.SensorState, i int, kind model.Kind, id string, start, end time.Time, startKnown bool) {
	t.Helper()
	if i >= len(st.History) {
		t.Fatalf("History has %d intervals, want index %d: %+v", len(st.History), i, st.History)
	}
	v := st.History[i]
	if v.Kind != kind || v.BundleID != id || !v.Start.Equal(start) || !v.End.Equal(end) || v.StartKnown != startKnown {
		t.Errorf("History[%d] = %+v; want %s/%s %v->%v startKnown=%v", i, v, kind, id, start, end, startKnown)
	}
}

func TestReduceNoEvents(t *testing.T) {
	st := Reduce(nil)
	if st.Known || len(st.Active) != 0 || len(st.History) != 0 {
		t.Errorf("got %+v", st)
	}
}

func TestReduceOpenInFirstEvent(t *testing.T) {
	st := Reduce([]Event{evAt(0, entX)})
	if !st.Known || len(st.Active) != 1 || len(st.History) != 0 {
		t.Fatalf("got %+v", st)
	}
	mustHold(t, st, 0, model.KindCamera, "x.x", at(0), false)
	if st.Active[0].Name != "X" {
		t.Errorf("Name = %q", st.Active[0].Name)
	}
	if !st.AsOf.Equal(at(0)) {
		t.Errorf("AsOf = %v", st.AsOf)
	}
}

func TestReduceOpenAfterEmpty(t *testing.T) {
	st := Reduce([]Event{evAt(0), evAt(1, entX)})
	if len(st.Active) != 1 || len(st.History) != 0 {
		t.Fatalf("got %+v", st)
	}
	mustHold(t, st, 0, model.KindCamera, "x.x", at(1), true)
	if !st.AsOf.Equal(at(1)) {
		t.Errorf("AsOf = %v", st.AsOf)
	}
}

func TestReduceClose(t *testing.T) {
	st := Reduce([]Event{evAt(0), evAt(1, entX), evAt(2)})
	if len(st.Active) != 0 || len(st.History) != 1 {
		t.Fatalf("got %+v", st)
	}
	mustInterval(t, st, 0, model.KindCamera, "x.x", at(1), at(2), true)
	if !st.AsOf.Equal(at(2)) {
		t.Errorf("AsOf = %v", st.AsOf)
	}
}

func TestReduceReopenAfterLongGap(t *testing.T) {
	st := Reduce([]Event{evAt(0), evAt(1, entX), evAt(2), evAt(6, entX)})
	if len(st.Active) != 1 || len(st.History) != 1 {
		t.Fatalf("got %+v", st)
	}
	mustHold(t, st, 0, model.KindCamera, "x.x", at(6), true)
	mustInterval(t, st, 0, model.KindCamera, "x.x", at(1), at(2), true)
}

func TestReduceReopenKeepsStartAcrossShortGaps(t *testing.T) {
	events := []Event{evAt(0), evAt(1, entX), evAt(2), evAt(5, entX), evAt(6), evAt(7, entX)}
	st := Reduce(events)
	if len(st.Active) != 1 || len(st.History) != 0 {
		t.Fatalf("got %+v", st)
	}
	mustHold(t, st, 0, model.KindCamera, "x.x", at(1), true)

	st = Reduce(append(events, evAt(9)))
	if len(st.Active) != 0 || len(st.History) != 1 {
		t.Fatalf("got %+v", st)
	}
	mustInterval(t, st, 0, model.KindCamera, "x.x", at(1), at(9), true)
}

func TestReduceReopenKeepsUnknownStart(t *testing.T) {
	st := Reduce([]Event{evAt(0, entX), evAt(1), evAt(2, entX)})
	if len(st.Active) != 1 || len(st.History) != 0 {
		t.Fatalf("got %+v", st)
	}
	mustHold(t, st, 0, model.KindCamera, "x.x", at(0), false)
}

func TestReduceDoesNotMergeDifferentKeys(t *testing.T) {
	micX := Entry{model.KindMic, "X", "x.x"}
	cameraY := Entry{model.KindCamera, "Y", "y.y"}
	st := Reduce([]Event{evAt(0), evAt(1, entX), evAt(2, micX, cameraY)})
	if len(st.Active) != 2 || len(st.History) != 1 {
		t.Fatalf("got %+v", st)
	}
	mustHold(t, st, 0, model.KindCamera, "y.y", at(2), true)
	mustHold(t, st, 1, model.KindMic, "x.x", at(2), true)
	mustInterval(t, st, 0, model.KindCamera, "x.x", at(1), at(2), true)
}

func TestReduceCloseOfHoldOpenBeforeWindow(t *testing.T) {
	st := Reduce([]Event{evAt(0, entG), evAt(1)})
	if len(st.Active) != 0 {
		t.Fatalf("got %+v", st)
	}
	mustInterval(t, st, 0, model.KindMic, "g.g", at(0), at(1), false)
}

func TestReduceEntryOrderIrrelevant(t *testing.T) {
	st := Reduce([]Event{evAt(0), evAt(1, entX, entG), evAt(2, entG, entX)})
	if len(st.Active) != 2 || len(st.History) != 0 {
		t.Fatalf("got %+v", st)
	}
	mustHold(t, st, 0, model.KindCamera, "x.x", at(1), true)
	mustHold(t, st, 1, model.KindMic, "g.g", at(1), true)
}

func TestReduceDuplicateKeyInOneEventCollapses(t *testing.T) {
	st := Reduce([]Event{evAt(0), evAt(1, entX, entX)})
	if len(st.Active) != 1 {
		t.Errorf("Active = %+v, want one hold", st.Active)
	}
}

func TestReduceTwoHoldersOfOneKind(t *testing.T) {
	a := Entry{model.KindMic, "A", "a.a"}
	b := Entry{model.KindMic, "B", "b.b"}
	st := Reduce([]Event{evAt(0), evAt(1, a, b)})
	if len(st.Active) != 2 {
		t.Fatalf("got %+v", st.Active)
	}
	mustHold(t, st, 0, model.KindMic, "a.a", at(1), true)
	mustHold(t, st, 1, model.KindMic, "b.b", at(1), true)
}

func TestReduceActiveOrder(t *testing.T) {
	aud := Entry{model.KindAudio, "Aud", "aud.id"}
	zzz := Entry{model.Kind("zzz"), "Zzz", "zzz.id"}
	cam := Entry{model.KindCamera, "Cam", "cam.id"}
	mic := Entry{model.KindMic, "Mic", "mic.id"}
	abc := Entry{model.Kind("abc"), "Abc", "abc.id"}
	scr := Entry{model.KindScreen, "Scr", "scr.id"}
	st := Reduce([]Event{evAt(0), evAt(1, aud, zzz, cam, mic, abc, scr)})
	var got []model.Kind
	for _, h := range st.Active {
		got = append(got, h.Kind)
	}
	want := []model.Kind{"cam", "mic", "scr", "aud", "abc", "zzz"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}

func TestReduceActiveOrderByNameWithinKind(t *testing.T) {
	b := Entry{model.KindMic, "Bravo", "b.b"}
	a := Entry{model.KindMic, "Alpha", "z.z"}
	st := Reduce([]Event{evAt(0), evAt(1, b, a)})
	if len(st.Active) != 2 || st.Active[0].Name != "Alpha" || st.Active[1].Name != "Bravo" {
		t.Errorf("got %+v", st.Active)
	}
}

func TestReduceHistoryNewestFirst(t *testing.T) {
	st := Reduce([]Event{evAt(0), evAt(1, entX), evAt(2), evAt(3, entG), evAt(4)})
	if len(st.History) != 2 {
		t.Fatalf("got %+v", st.History)
	}
	mustInterval(t, st, 0, model.KindMic, "g.g", at(3), at(4), true)
	mustInterval(t, st, 1, model.KindCamera, "x.x", at(1), at(2), true)
}

func TestReduceHistoryCapped(t *testing.T) {
	events := []Event{evAt(0)}
	for i := 0; i < 250; i++ {
		events = append(events, evAt(1+5*i, entX), evAt(2+5*i))
	}
	st := Reduce(events)
	if len(st.History) != MaxHistory {
		t.Fatalf("len(History) = %d, want %d", len(st.History), MaxHistory)
	}
	lastClose := at(2 + 5*249)
	if !st.History[0].End.Equal(lastClose) {
		t.Errorf("History[0].End = %v, want %v", st.History[0].End, lastClose)
	}
}
