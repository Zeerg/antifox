package server

import "log"

// failSeededTask marks a task whose seed target could not be recorded as
// failed, so it never runs with an empty scope.
func (s *Server) failSeededTask(t *Task, cause error) {
	log.Printf("[seed] task %s: %v — marking it failed", t.ID, cause)
	if _, err := s.m.SetTaskStatusGuarded(t.ID, "failed"); err != nil {
		log.Printf("[seed] task %s: mark failed: %v", t.ID, err)
	}
}
