package intercept

import "fmt"

// Validate reports whether c can be stored.
func (c JudgeConfig) Validate() error {
	if c.ProfileID < 0 {
		return fmt.Errorf("judge profile id must not be negative")
	}
	if c.TimeoutSeconds <= 0 || c.TimeoutSeconds > 300 {
		return fmt.Errorf("judge timeout must be between 1 and 300 seconds")
	}
	if c.AskTimeoutSeconds <= 0 || c.AskTimeoutSeconds > 86400 {
		return fmt.Errorf("judge approval timeout must be between 1 and 86400 seconds")
	}
	if c.FailAction != "ask" && c.FailAction != "deny" {
		return fmt.Errorf("judge fail action must be ask or deny")
	}
	if c.AskTimeoutAction != "deny" {
		return fmt.Errorf("judge approval timeout action must be deny")
	}
	return nil
}
