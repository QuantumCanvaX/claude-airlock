//go:build !windows

package ui

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// RunGUI on non-Windows runs the exact embedded Aura Bento UI over a local token-protected preview server
// so developers can visually QA and capture screenshots from macOS/Linux.
func RunGUI(previewMode bool) int {
	ctrl := NewAppController(previewMode)
	defer ctrl.CleanupBeforeQuit()

	urlStr, shutdown, err := ctrl.StartLoopbackUIServer()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[UI PREVIEW ERROR] %v\n", err)
		return 1
	}
	defer shutdown()

	fmt.Printf("UI_PREVIEW_URL=%s\n", urlStr)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	return 0
}
