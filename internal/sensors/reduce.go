package sensors

import (
	"cmp"
	"slices"
	"time"

	"github.com/phspagiari/onair/internal/model"
)

// MaxHistory bounds the closed intervals Reduce returns.
const MaxHistory = 200

const holdReacquireGap = 3 * time.Second

type holdKey struct {
	kind model.Kind
	id   string
}

// Reduce folds events (ascending by At) into who holds what since when, plus the
// closed intervals. It sets Known, Active, History and AsOf only.
func Reduce(events []Event) model.SensorState {
	if len(events) == 0 {
		return model.SensorState{}
	}
	open := map[holdKey]model.Hold{}
	closed := map[holdKey]model.Interval{}
	var history []model.Interval
	for i, e := range events {
		present := make(map[holdKey]Entry, len(e.Entries))
		for _, en := range e.Entries {
			k := holdKey{en.Kind, en.BundleID}
			if _, dup := present[k]; !dup {
				present[k] = en
			}
		}
		for k, h := range open {
			if _, still := present[k]; still {
				continue
			}
			closed[k] = model.Interval{
				Kind: h.Kind, BundleID: h.BundleID, Name: h.Name,
				Start: h.Since, StartKnown: h.SinceKnown, End: e.At,
			}
			delete(open, k)
		}
		for k, en := range present {
			if _, held := open[k]; held {
				continue
			}
			h := model.Hold{
				Kind: en.Kind, BundleID: en.BundleID, Name: en.Name,
				Since: e.At, SinceKnown: i > 0,
			}
			if interval, ok := closed[k]; ok {
				if e.At.Sub(interval.End) <= holdReacquireGap {
					h.Since, h.SinceKnown = interval.Start, interval.StartKnown
				} else {
					history = append(history, interval)
				}
				delete(closed, k)
			}
			open[k] = h
		}
	}
	for _, interval := range closed {
		history = append(history, interval)
	}

	var active []model.Hold
	for _, h := range open {
		active = append(active, h)
	}
	slices.SortFunc(active, func(a, b model.Hold) int {
		return cmp.Or(compareKind(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name), cmp.Compare(a.BundleID, b.BundleID))
	})
	slices.SortFunc(history, func(a, b model.Interval) int {
		return cmp.Or(
			b.End.Compare(a.End), // newest first
			compareKind(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name), cmp.Compare(a.BundleID, b.BundleID),
			a.Start.Compare(b.Start),
		)
	})
	if len(history) > MaxHistory {
		history = history[:MaxHistory]
	}
	return model.SensorState{
		Known:   true,
		Active:  active,
		History: history,
		AsOf:    events[len(events)-1].At,
	}
}

// compareKind orders model.KnownKinds first, in their declared order, then any
// other kind alphabetically.
func compareKind(a, b model.Kind) int {
	return cmp.Or(cmp.Compare(kindRank(a), kindRank(b)), cmp.Compare(a, b))
}

func kindRank(k model.Kind) int {
	if i := slices.Index(model.KnownKinds, k); i >= 0 {
		return i
	}
	return len(model.KnownKinds)
}
