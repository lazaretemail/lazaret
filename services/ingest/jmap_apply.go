// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

// Carrying out a rule's action on a JMAP mailbox: move it, flag it, mark it read.
//
// Found by Message-ID across the whole account, like Remove. A message the recipient
// has already filed somewhere still gets flagged, and a move takes it from wherever
// it is now.

// Apply implements Filer.
func (s *JMAPSource) Apply(ctx context.Context, op, messageID string, config map[string]string) error {
	c, err := s.connect(ctx)
	if err != nil {
		return err
	}
	ids, err := c.findByMessageID(ctx, messageID)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil // already gone, as with IMAP
	}

	switch op {
	case "trash":
		return s.moveToRole(ctx, c, ids, "trash")
	case "spam":
		return s.moveToRole(ctx, c, ids, "junk")
	case "move":
		folder := strings.TrimSpace(config["folder"])
		if folder == "" {
			return fmt.Errorf("move: no folder configured")
		}
		// findMailbox refuses a name that doesn't exist rather than creating it,
		// for the reason given on IMAPSource.moveTo.
		dest, err := c.findMailbox(ctx, folder)
		if err != nil {
			return err
		}
		return c.update(ctx, ids, map[string]any{"mailboxIds": map[string]bool{dest: true}})
	case "flag":
		return c.update(ctx, ids, map[string]any{"keywords/$flagged": true})
	case "mark_read":
		return c.update(ctx, ids, map[string]any{"keywords/$seen": true})
	default:
		return fmt.Errorf("jmap: unknown action %q", op)
	}
}

// moveToRole moves into the mailbox the server marks with a role. Unlike IMAP there's
// no name to fall back on: RFC 8621 makes roles part of the data model, so a server
// without a trash role has no trash.
func (s *JMAPSource) moveToRole(ctx context.Context, c *jmapClient, ids []string, role string) error {
	boxes, err := c.mailboxes(ctx)
	if err != nil {
		return err
	}
	dest := byRole(boxes, role)
	if dest == "" {
		return fmt.Errorf("jmap: the account has no mailbox with the %s role", role)
	}
	return c.update(ctx, ids, map[string]any{"mailboxIds": map[string]bool{dest: true}})
}

// Walking existing mail for a retrospective scan.
//
// Simpler than IMAP's version. Email/query filters on receivedAt to the second
// ("after" is inclusive, "before" exclusive, which is exactly [from, until)) and sorts
// on it server-side, so there's no day-widening and no re-sorting by hand. sortByTime
// is still applied to each batch, because it's free and the promise is ours to keep.

// jmapBackfillBatch is how many messages are downloaded at once.
const jmapBackfillBatch = 50

// Walk implements HistoricalSource.
func (s *JMAPSource) Walk(ctx context.Context, from, until time.Time, visit func(context.Context, RawMessage) error) error {
	c, err := s.connect(ctx)
	if err != nil {
		return err
	}
	box, err := c.findMailbox(ctx, s.mailbox())
	if err != nil {
		return err
	}
	filter := map[string]any{
		"inMailbox": box,
		"after":     from.UTC().Format(time.RFC3339),
		"before":    until.UTC().Format(time.RFC3339),
	}

	// Paged by position. Mail arriving during the walk lands after `until` and
	// doesn't shift the pages, since the query is sorted by receivedAt and bounded.
	for position := 0; ; position += jmapBackfillBatch {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ids, err := c.queryPage(ctx, filter, position, jmapBackfillBatch, true)
		if err != nil {
			return fmt.Errorf("searching the window: %w", err)
		}
		if len(ids) == 0 {
			return nil
		}
		metas, err := c.getMeta(ctx, ids)
		if err != nil {
			return err
		}
		batch := make([]RawMessage, 0, len(metas))
		for _, m := range metas {
			raw, err := c.download(ctx, m.BlobID)
			if err != nil {
				// One bad message doesn't end the scan; see IMAPSource.Walk.
				if !errors.Is(err, errJMAPGone) {
					log.Printf("jmap: backfill %s: %v", m.ID, err)
				}
				continue
			}
			batch = append(batch, RawMessage{
				Raw: raw, Source: s.Name(), Mailbox: s.mailbox(), MailboxID: s.MailboxID,
				ProviderID: m.ID, ReceivedAt: m.receivedAt(),
			})
		}
		sortByTime(batch)
		for _, msg := range batch {
			if err := visit(ctx, msg); err != nil {
				return err
			}
		}
		if len(ids) < jmapBackfillBatch {
			return nil
		}
	}
}
