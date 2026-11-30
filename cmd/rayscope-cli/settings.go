package main

import (
	"errors"
	"fmt"
	"strings"
)

// settings shows or changes shared preferences:
//
//	settings                          show
//	settings keep-secrets on|off      keep credentials in history verbatim (default off: redacted)
//	settings redact-history           redact credentials in runs already saved
func (c *cli) settings(args []string) error {
	sub := "show"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "show", "list":
		keep := c.svc.KeepSecrets()
		if c.json {
			c.emit(map[string]any{"keepSecrets": keep, "dataDir": c.svc.Store.Dir})
			return nil
		}
		state := green("off") + dim(" — credentials are redacted before runs are saved")
		if keep {
			state = yellow("on") + dim(" — credentials are saved verbatim in history")
		}
		fmt.Println("keep-secrets  " + state)
		fmt.Println(dim("data          " + c.svc.Store.Dir))
	case "keep-secrets", "keepsecrets":
		if len(args) != 1 {
			return errors.New("usage: settings keep-secrets on|off")
		}
		var on bool
		switch strings.ToLower(args[0]) {
		case "on", "true", "yes", "1":
			on = true
		case "off", "false", "no", "0":
		default:
			return errors.New("usage: settings keep-secrets on|off")
		}
		if err := c.svc.SetKeepSecrets(on); err != nil {
			return err
		}
		if c.json {
			c.emit(map[string]any{"keepSecrets": on})
			return nil
		}
		if on {
			fmt.Println("keep-secrets on: new runs keep Authorization/Cookie/API-key values, cookies and URL tokens in history")
		} else {
			fmt.Println("keep-secrets off: credentials are redacted before runs are saved")
			fmt.Println(dim("runs saved earlier are unchanged; 'rayscope-cli settings redact-history' scrubs them"))
		}
	case "redact-history":
		n, err := c.svc.RedactHistory()
		if err != nil {
			return err
		}
		if c.json {
			c.emit(map[string]any{"redacted": n})
			return nil
		}
		fmt.Printf("redacted %d history entr%s\n", n, map[bool]string{true: "y", false: "ies"}[n == 1])
	default:
		return fmt.Errorf("unknown settings subcommand %q (show, keep-secrets on|off, redact-history)", sub)
	}
	return nil
}
