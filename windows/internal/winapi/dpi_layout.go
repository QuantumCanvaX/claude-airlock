package winapi

import "math"

// Rect mirrors Win32 RECT in physical pixels.
type Rect struct {
	Left, Top, Right, Bottom int32
}

// WindowPlacement describes the DPI-scaled outer window geometry and minimum track size (in physical pixels).
type WindowPlacement struct {
	X, Y          int32
	Width, Height int32
	MinW, MinH    int32
}

// ComputeDPIWindowPlacement converts logical CSS client sizes into DPI-aware physical outer window dimensions,
// adds non-client frame insets (chromeW/chromeH), clamps to 94% of the monitor work area (avoiding taskbar overlap),
// and centers the window within workArea.
func ComputeDPIWindowPlacement(
	dpi uint32,
	logicalClientW, logicalClientH int,
	minLogicalClientW, minLogicalClientH int,
	chromeW, chromeH int,
	workArea Rect,
) WindowPlacement {
	if dpi < 96 {
		dpi = 96
	}
	scale := float64(dpi) / 96.0
	if chromeW < 0 {
		chromeW = 0
	}
	if chromeH < 0 {
		chromeH = 0
	}

	desiredW := int(math.Round(float64(logicalClientW)*scale)) + chromeW
	desiredH := int(math.Round(float64(logicalClientH)*scale)) + chromeH
	minW := int(math.Round(float64(minLogicalClientW)*scale)) + chromeW
	minH := int(math.Round(float64(minLogicalClientH)*scale)) + chromeH

	workW := int(workArea.Right - workArea.Left)
	workH := int(workArea.Bottom - workArea.Top)
	if workW > 0 && workH > 0 {
		maxW := int(math.Round(float64(workW) * 0.94))
		maxH := int(math.Round(float64(workH) * 0.94))
		if maxW < 400 {
			maxW = workW
		}
		if maxH < 320 {
			maxH = workH
		}
		if desiredW > maxW {
			desiredW = maxW
		}
		if desiredH > maxH {
			desiredH = maxH
		}
		if minW > desiredW {
			minW = desiredW
		}
		if minH > desiredH {
			minH = desiredH
		}
	}

	x := workArea.Left
	y := workArea.Top
	if workW > desiredW {
		x = workArea.Left + int32((workW-desiredW)/2)
	}
	if workH > desiredH {
		y = workArea.Top + int32((workH-desiredH)/2)
	}

	return WindowPlacement{
		X:      x,
		Y:      y,
		Width:  int32(desiredW),
		Height: int32(desiredH),
		MinW:   int32(minW),
		MinH:   int32(minH),
	}
}
