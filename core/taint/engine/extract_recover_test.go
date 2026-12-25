package engine

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// TestExtractUnitsRecoversFromAPanic: a defect in one file's extraction costs
// that file's flows, not the scan.
func TestExtractUnitsRecoversFromAPanic(t *testing.T) {
	orig := extractUnitsFn
	t.Cleanup(func() { extractUnitsFn = orig })
	extractUnitsFn = func(string, lexctx.Lang, []byte) []unitDraft { panic("boom") }

	before := ExtractPanics()
	if units := ExtractUnits("a.php", lexctx.LangPHP, []byte("<?php echo $x;")); units != nil {
		t.Fatalf("units = %v, want nil", units)
	}
	ExtractUnits("a.php", lexctx.LangPHP, nil) // read again
	ExtractUnits("b.php", lexctx.LangPHP, nil)
	if n := ExtractPanicsSince(before); n != 2 {
		t.Fatalf("%d files, want 2", n)
	}
	if n := ExtractPanicsSince(ExtractPanics()); n != 0 {
		t.Fatalf("%d files since now, want 0", n)
	}
}
