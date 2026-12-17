package server

import "antifox/db"

// retryPolicy reads the process-wide LLM reliability policy. A missing DB or
// setting yields the zero policy, preserving the built-in breaker behavior.
func (s *Server) retryPolicy() db.LLMRetryPolicy {
	if s == nil || s.m == nil || s.m.pg == nil {
		return db.LLMRetryPolicy{}
	}
	return s.m.pg.LLMRetryPolicy()
}

// applyRetryPolicy pushes hot-path settings into the long-lived breaker
// registry. It runs at startup and whenever the pool configuration is saved.
func (s *Server) applyRetryPolicy() {
	if s == nil || s.llmHealth == nil {
		return
	}
	rule := s.retryPolicy().Breaker
	s.llmHealth.SetPolicy(rule.Attempts, rule.Interval())
}
