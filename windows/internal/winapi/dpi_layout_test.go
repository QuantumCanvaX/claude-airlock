package winapi

import "testing"

func TestComputeDPIWindowPlacement(t *testing.T) {
	// 1. Standard 1080p @ 100% (96 DPI): exact 960x700 client + chrome
	p100 := ComputeDPIWindowPlacement(96, 960, 700, 840, 604, 16, 39, Rect{0, 0, 1920, 1040})
	if p100.Width != 976 || p100.Height != 739 {
		t.Fatalf("100%% DPI: expected 976x739, got %dx%d", p100.Width, p100.Height)
	}
	if p100.MinW != 856 || p100.MinH != 643 {
		t.Fatalf("100%% DPI min: expected 856x643, got %dx%d", p100.MinW, p100.MinH)
	}

	// 2. 4K @ 200% (192 DPI): scaled 2x client + scaled chrome, centered
	p4k := ComputeDPIWindowPlacement(192, 960, 700, 840, 604, 32, 78, Rect{0, 0, 3840, 2064})
	if p4k.Width != 1952 || p4k.Height != 1478 {
		t.Fatalf("4K 200%% DPI: expected 1952x1478, got %dx%d", p4k.Width, p4k.Height)
	}
	if p4k.X != (3840-1952)/2 || p4k.Y != (2064-1478)/2 {
		t.Fatalf("4K 200%% center mismatch: (%d,%d)", p4k.X, p4k.Y)
	}

	// 3. 2560x1600 laptop @ 200% (192 DPI): height clamped to 94% of work area so taskbar is never obscured
	p25k := ComputeDPIWindowPlacement(192, 960, 700, 840, 604, 32, 78, Rect{0, 0, 2560, 1504})
	if p25k.Width != 1952 || p25k.Height > 1420 || p25k.Height < 1400 {
		t.Fatalf("2560x1600@200%% unexpected size: %dx%d", p25k.Width, p25k.Height)
	}
	if p25k.MinH > p25k.Height || p25k.MinW > p25k.Width {
		t.Fatalf("min size (%dx%d) must never exceed clamped window (%dx%d)", p25k.MinW, p25k.MinH, p25k.Width, p25k.Height)
	}

	// 4. 1920x1080 laptop @ 150% (144 DPI): height clamped cleanly to work area
	p150 := ComputeDPIWindowPlacement(144, 960, 700, 840, 604, 24, 58, Rect{0, 0, 1920, 1020})
	if p150.Width != 1464 || p150.Height > 965 || p150.Height < 950 {
		t.Fatalf("1080p@150%% unexpected size: %dx%d", p150.Width, p150.Height)
	}
	if p150.MinH > p150.Height {
		t.Fatalf("1080p@150%% minH (%d) must be <= clamped height (%d)", p150.MinH, p150.Height)
	}
}
