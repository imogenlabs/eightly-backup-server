package main

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// protocolListener returns either a *tls.Conn (recognized by net/http) or a
// plain connection to the SAME http.Server. Its handler, timeouts and ConnState
// hook therefore apply to both protocols, including partial TLS handshakes.
type protocolListener struct {
	net.Listener
	cert    *tls.Certificate
	timeout time.Duration
	state   func(net.Conn, http.ConnState)
	ready   chan net.Conn
	done    chan struct{}
	slots   chan struct{}
	once    sync.Once
	mu      sync.Mutex
	pending map[net.Conn]struct{}
}

func newProtocolListener(ln net.Listener, cert *tls.Certificate, timeout time.Duration, maxPending int, state func(net.Conn, http.ConnState)) net.Listener {
	if cert == nil {
		return ln
	}
	p := &protocolListener{Listener: ln, cert: cert, timeout: timeout, state: state, ready: make(chan net.Conn), done: make(chan struct{}), slots: make(chan struct{}, maxPending), pending: make(map[net.Conn]struct{})}
	go p.run()
	return p
}

func (p *protocolListener) run() {
	defer p.Close()
	var retryDelay time.Duration
	for {
		select {
		case p.slots <- struct{}{}:
		case <-p.done:
			return
		}
		c, err := p.Listener.Accept()
		if err != nil {
			<-p.slots
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Temporary() {
				if retryDelay == 0 {
					retryDelay = 5 * time.Millisecond
				} else {
					retryDelay = min(retryDelay*2, time.Second)
				}
				timer := time.NewTimer(retryDelay)
				select {
				case <-timer.C:
					continue
				case <-p.done:
					timer.Stop()
					return
				}
			}
			return
		}
		retryDelay = 0
		deadline := time.Now().Add(p.timeout)
		p.mu.Lock()
		select {
		case <-p.done:
			p.mu.Unlock()
			c.Close()
			return
		default:
		}
		p.pending[c] = struct{}{}
		p.mu.Unlock()
		if p.state != nil {
			p.state(c, http.StateNew)
		}
		go p.inspect(c, deadline)
	}
}

func (p *protocolListener) inspect(c net.Conn, deadline time.Time) {
	defer func() { <-p.slots }()
	c.SetReadDeadline(deadline)
	reader := bufio.NewReader(c)
	first, err := reader.Peek(1)
	if err != nil {
		c.Close()
		if p.state != nil {
			p.state(c, http.StateClosed)
		}
		p.mu.Lock()
		delete(p.pending, c)
		p.mu.Unlock()
		return
	}
	var routed net.Conn = &bufferedConn{Conn: c, reader: reader, initialDeadline: deadline}
	if first[0] == 0x16 {
		routed = tls.Server(routed, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*p.cert}})
	}
	select {
	case p.ready <- routed:
		p.mu.Lock()
		delete(p.pending, c)
		p.mu.Unlock()
	case <-p.done:
		c.Close()
		if p.state != nil {
			p.state(c, http.StateClosed)
		}
	}
}

func (p *protocolListener) Accept() (net.Conn, error) {
	select {
	case c := <-p.ready:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}

func (p *protocolListener) Close() error {
	var err error
	p.once.Do(func() {
		close(p.done)
		err = p.Listener.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		for c := range p.pending {
			c.Close()
		}
	})
	return err
}

// Keep the first header/handshake budget anchored at physical acceptance.
// StateActive restores net/http's requested body deadlines once headers finish;
// subsequent keep-alive requests use newHTTPServer's ordinary timeouts.
type bufferedConn struct {
	net.Conn
	reader                      *bufio.Reader
	mu                          sync.Mutex
	initialDeadline             time.Time
	firstRequestComplete        bool
	readDeadline, writeDeadline time.Time
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func (c *bufferedConn) SetReadDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = deadline
	if !c.firstRequestComplete && (deadline.IsZero() || deadline.After(c.initialDeadline)) {
		deadline = c.initialDeadline
	}
	return c.Conn.SetReadDeadline(deadline)
}

func (c *bufferedConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = deadline
	if !c.firstRequestComplete && !deadline.IsZero() && deadline.After(c.initialDeadline) {
		deadline = c.initialDeadline
	}
	return c.Conn.SetWriteDeadline(deadline)
}

func bufferedConnection(c net.Conn) *bufferedConn {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	bc, _ := c.(*bufferedConn)
	return bc
}

func firstRequestActive(c net.Conn) {
	if bc := bufferedConnection(c); bc != nil {
		bc.mu.Lock()
		defer bc.mu.Unlock()
		if !bc.firstRequestComplete {
			bc.firstRequestComplete = true
			bc.Conn.SetReadDeadline(bc.readDeadline)
			bc.Conn.SetWriteDeadline(bc.writeDeadline)
		}
	}
}

// Use the physical connection as the tracker key before and after inspection.
func physicalConn(c net.Conn) net.Conn {
	if bc := bufferedConnection(c); bc != nil {
		return bc.Conn
	}
	return c
}
