package cmd

import (
	"fmt"
	"io"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
)

// renderInvestigation prints the investigation of one governed action
// operation (#577): the headline, one line per question and the next step,
// worded by action.Investigate as the Operations Console shows them.
func renderInvestigation(w io.Writer, inv *action.Investigation) {
	if inv == nil {
		return
	}
	fmt.Fprintf(w, "\n  %s\n\n", inv.Headline)
	for _, l := range inv.Lines {
		fmt.Fprintf(w, "  %-12s %s\n", l.Label, l.Text)
	}
	fmt.Fprintf(w, "\n  %-12s %s\n", "Next", inv.Next.Text)
	for _, c := range inv.Next.Commands {
		fmt.Fprintf(w, "  %-12s   %s\n", "", c)
	}
	fmt.Fprintln(w)
}

// renderActionLifecycle names, in `talon audit show`, the operation an
// action lifecycle record belongs to and where the whole operation is read.
func renderActionLifecycle(w io.Writer, ev *evidence.Evidence) {
	l := ev.ActionLifecycle
	if l == nil {
		return
	}
	fmt.Fprintln(w, "Action Gateway")
	fmt.Fprintf(w, "  Operation:   %s (ref %s) · transition %d %s\n", l.OperationID, l.OperationRef, l.Sequence, l.Event)
	fmt.Fprintf(w, "  Whole operation: %s\n", action.VerifyCommand(ev.TenantID, ev.AgentID, l.OperationID))
}
