package service

import (
	"context"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

const (
	// auditExportSettle is how long an event is held back from the export.
	auditExportSettle  = 10 * time.Second
	auditExportDefault = 500
	auditExportMax     = 1000
)

// AuditLine is one audit event as the export writes it. Every key is always
// present, in this order. New keys may be added at the end.
type AuditLine struct {
	ID        string            `json:"id"`
	Type      string            `json:"type"`
	CreatedAt string            `json:"created_at"` // UTC with milliseconds
	TenantID  string            `json:"tenant_id"`
	ActorType string            `json:"actor_type"`
	ActorID   string            `json:"actor_id"`
	TargetID  string            `json:"target_id"`
	IP        string            `json:"ip"`
	UserAgent string            `json:"user_agent"`
	RequestID string            `json:"request_id"`
	Metadata  map[string]string `json:"metadata"` // never nil
}

// NewAuditLine is the only place that turns an event into a line.
func NewAuditLine(e *domain.AuditEvent) AuditLine {
	md := e.Metadata
	if md == nil {
		md = map[string]string{}
	}
	return AuditLine{
		ID: e.ID, Type: e.Type, CreatedAt: e.CreatedAt.UTC().Format("2006-01-02T15:04:05.000Z"), TenantID: e.TenantID,
		ActorType: e.ActorType, ActorID: e.ActorID, TargetID: e.TargetID, IP: e.IP, UserAgent: e.UserAgent,
		RequestID: e.RequestID, Metadata: md,
	}
}

// AuditExport is one page of the audit export. NextCursor is the position
// after the last event; it is empty only when no cursor was sent and nothing
// matched.
type AuditExport struct {
	Events     []*domain.AuditEvent
	NextCursor string
}

// Lines returns the page's events as lines, in the same order.
func (x *AuditExport) Lines() []AuditLine {
	lines := make([]AuditLine, len(x.Events))
	for i, e := range x.Events {
		lines[i] = NewAuditLine(e)
	}
	return lines
}

// ExportAuditEvents returns up to limit of the tenant's audit events (0 means
// 500), oldest first: the exact reverse of ListAuditEvents. A page with fewer
// events than the limit is the last one for now.
//
// Events of the last 10 seconds are held back. An event gets its time from
// the clock of the instance that made it and is stored a little later, so a
// very recent one could still appear behind a cursor that a caller has already
// passed. A difference between instance clocks and the time a write takes
// count together against those 10 seconds; if they come to more, an event can
// still be missed. A caller that needs certainty reads an overlapping time
// window again, without a cursor, and drops duplicates by ID.
//
// The cursor is a position in the trail, not a snapshot: sent again later, it
// returns what has been added since. A caller stores it only after it has
// stored every event of the page. It is bound to the tenant and to the type
// and actor filters, but not to From and Until, so a caller may move its
// window forward. With a cursor, From cannot go back before it; to read a
// window again, leave the cursor out.
func (s *Service) ExportAuditEvents(ctx context.Context, tenantID string, f store.AuditFilter, cursor string, limit int) (*AuditExport, error) {
	if limit == 0 {
		limit = auditExportDefault
	}
	if limit < 0 || limit > auditExportMax {
		return nil, domain.Invalid("limit", "must be between 1 and 1000")
	}
	if !f.From.IsZero() && !f.Until.IsZero() && !f.Until.After(f.From) {
		return nil, domain.Invalid("to", "must be after from")
	}
	scope := listScope("audit-export", tenantID, f.Type, f.ActorID)
	var after *store.Cursor
	if cursor != "" {
		var err error
		if after, err = decodeCursor(scope, cursor); err != nil {
			return nil, err
		}
	}

	f.From, f.Until = ceilMilli(f.From), ceilMilli(f.Until)
	if settled := s.now().Add(-auditExportSettle); f.Until.IsZero() || f.Until.After(settled) {
		f.Until = settled
	}
	events, err := s.store.ExportAuditEvents(ctx, tenantID, f, after, limit)
	if err != nil {
		return nil, err
	}
	if len(events) > 0 {
		last := events[len(events)-1]
		cursor = encodeCursor(scope, store.Cursor{CreatedAt: last.CreatedAt, ID: last.ID})
	}
	return &AuditExport{Events: events, NextCursor: cursor}, nil
}

// ceilMilli rounds t up to a whole millisecond. Events have whole-millisecond
// times, so a bound means the same rounded up; the databases would round it
// down, which moves it to the other side of an event.
func ceilMilli(t time.Time) time.Time {
	if down := t.Truncate(time.Millisecond); down.Before(t) {
		return down.Add(time.Millisecond)
	}
	return t
}
