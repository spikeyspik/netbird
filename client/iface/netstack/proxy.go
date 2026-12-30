package netstack

import (
	"errors"
	"net"
	"sync"

	"github.com/things-go/go-socks5"
)

const (
	DefaultSocks5Port = 1080
)

// Proxy serves SOCKS5 connections on the netstack.
type Proxy struct {
	server *socks5.Server

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

func NewSocks5(dialer Dialer) (*Proxy, error) {
	server := socks5.NewServer(
		socks5.WithDial(dialer.Dial),
	)

	return &Proxy{
		server: server,
	}, nil
}

// ListenAndServe accepts SOCKS5 connections until Close is called.
func (s *Proxy) ListenAndServe(addr string) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	listener, err := net.Listen("tcp", addr)
	s.listener = listener
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := s.server.Serve(listener); !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// Close prevents a pending start or stops the active listener.
func (s *Proxy) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.listener == nil {
		return nil
	}
	return s.listener.Close()
}
