package blobs

// Stored returns how many bytes the service believes are stored.
func (s *Service) Stored() int64 {
	s.room.mu.Lock()
	defer s.room.mu.Unlock()
	return s.room.stored + s.room.reserved
}
