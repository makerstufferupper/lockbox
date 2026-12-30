package api

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// httpToHTTPSListener wraps a TCP listener so that TLS ClientHello connections (first byte 0x16)
// are handed to crypto/tls while plain HTTP connections on the same port receive a 308 redirect
// to https://<Host><RequestURI>.
type httpToHTTPSListener struct {
	base      net.Listener
	tlsConfig *tls.Config
	ready     chan net.Conn
	errCh     chan error
	done      chan struct{}
}

func newHTTPToHTTPSListener(base net.Listener, tlsConfig *tls.Config) *httpToHTTPSListener {
	l := &httpToHTTPSListener{
		base:      base,
		tlsConfig: tlsConfig,
		ready:     make(chan net.Conn, 64),
		errCh:     make(chan error, 1),
		done:      make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *httpToHTTPSListener) acceptLoop() {
	defer close(l.ready)
	for {
		conn, err := l.base.Accept()
		if err != nil {
			select {
			case l.errCh <- err:
			default:
			}
			return
		}
		go l.classify(conn)
	}
}

func (l *httpToHTTPSListener) classify(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 4096)
	first, err := br.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	// 0x16 is the TLS Handshake record type (ClientHello)
	if len(first) == 1 && first[0] == 0x16 {
		wrapped := &bufferedConn{Conn: conn, r: br}
		tlsConn := tls.Server(wrapped, l.tlsConfig)
		select {
		case l.ready <- tlsConn:
		case <-l.done:
			_ = tlsConn.Close()
		}
		return
	}

	// Plain HTTP on HTTPS port -> respond 308 Permanent Redirect to https://
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	host := req.Host
	if host == "" {
		host = conn.LocalAddr().String()
	}
	// Strip CR/LF to prevent header injection
	host = strings.NewReplacer("\r", "", "\n", "").Replace(host)
	uri := strings.NewReplacer("\r", "", "\n", "").Replace(req.URL.RequestURI())
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	location := fmt.Sprintf("https://%s%s", host, uri)
	body := fmt.Sprintf("Redirecting to %s\n", location)
	resp := fmt.Sprintf(
		"HTTP/1.1 308 Permanent Redirect\r\n"+
			"Location: %s\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n%s",
		location, len(body), body,
	)
	_, _ = io.WriteString(conn, resp)
}

func (l *httpToHTTPSListener) Accept() (net.Conn, error) {
	select {
	case c, ok := <-l.ready:
		if !ok {
			select {
			case err := <-l.errCh:
				return nil, err
			default:
				return nil, net.ErrClosed
			}
		}
		return c, nil
	case err := <-l.errCh:
		return nil, err
	}
}

func (l *httpToHTTPSListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return l.base.Close()
}

func (l *httpToHTTPSListener) Addr() net.Addr {
	return l.base.Addr()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
