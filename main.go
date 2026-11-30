// Command rayscope is the Rayscope desktop app (Wails + WebView2).
package main

import (
	"fmt"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/itsharryshelton/rayscope/frontend"
	"github.com/itsharryshelton/rayscope/internal/app"
)

func main() {
	a, err := app.New("app")
	if err != nil {
		fmt.Fprintln(os.Stderr, "rayscope:", err)
		os.Exit(1)
	}
	err = wails.Run(&options.App{
		Title:            "Rayscope",
		Width:            1440,
		Height:           920,
		MinWidth:         960,
		MinHeight:        600,
		AssetServer:      &assetserver.Options{Assets: frontend.Dist()},
		BackgroundColour: &options.RGBA{R: 13, G: 16, B: 21, A: 255},
		OnStartup:        app.StartupHook(a),
		Bind:             []interface{}{a},
		Windows: &windows.Options{
			Theme: windows.SystemDefault,
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "rayscope:", err)
		os.Exit(1)
	}
}
