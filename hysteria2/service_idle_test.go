package hysteria2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/hysteria2/internal/protocol"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

const testPassword = "password"

var echoAddress = M.ParseSocksaddr("127.0.0.1:9")

// The client keeps idle connections, as clients without
// SetKeepIdleConnections(false) do, so any close observed comes from the server.
func TestSessionIdleTimeoutClosesDrainedTCPSession(t *testing.T) {
	t.Parallel()
	timers, client := startIdleTestPair(t, ServiceOptions{SessionIdleTimeout: time.Hour})

	stream := dialEcho(t, client)
	first := currentQUICConn(t, client)
	timers.next(t)()
	echo(t, stream)

	stream.Close()
	timers.expireUntilClosed(t, first)

	dialEcho(t, client).Close()
	if currentQUICConn(t, client) == first {
		t.Fatal("client reused the closed session")
	}
}

func TestSessionIdleTimeoutWaitsForUDPSession(t *testing.T) {
	t.Parallel()
	udpSessions := make(chan N.PacketConn, 1)
	timers, client := startIdleTestPair(t, ServiceOptions{
		SessionIdleTimeout: time.Hour,
		Handler:            echoHandler{packetConns: udpSessions},
	})

	packetConn, err := client.ListenPacket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	session := currentQUICConn(t, client)
	echoPacket(t, packetConn)
	timers.next(t)()
	echoPacket(t, packetConn)

	(<-udpSessions).Close()
	timers.expireUntilClosed(t, session)
}

func TestSessionIdleTimeoutClosesWithStalledRequest(t *testing.T) {
	t.Parallel()
	const streamReceiveWindow = 1024
	// The write below fits the server's receive window only once the server is
	// reading the request, which then never completes.
	timers, client := startIdleTestPair(t, ServiceOptions{
		SessionIdleTimeout: time.Hour,
		QUICOptions:        qtls.QUICOptions{StreamReceiveWindow: streamReceiveWindow},
	})
	dialEcho(t, client).Close()
	session := currentQUICConn(t, client)

	stream, err := session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	request := quicvarint.Append(nil, protocol.FrameTypeTCPRequest)
	request = quicvarint.Append(request, uint64(len(echoAddress.String())))
	request = append(request, echoAddress.String()...)
	request = quicvarint.Append(request, protocol.MaxPaddingLength)
	request = append(request, make([]byte, protocol.MaxPaddingLength-streamReceiveWindow/2)...)
	stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = stream.Write(request)
	if err != nil {
		t.Fatal(err)
	}
	timers.expireUntilClosed(t, session)
}

func TestSessionIdleTimeoutCoversMasqueradedAuth(t *testing.T) {
	t.Parallel()
	address, roots, timers := startIdleTestService(t, ServiceOptions{
		SessionIdleTimeout:    time.Hour,
		ReceiveBPS:            1 << 20,
		IgnoreClientBandwidth: true,
	})
	rawConn, err := N.SystemDialer.DialContext(t.Context(), "udp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	var session *quic.Conn
	transport, err := qtls.CreateTransport(rawConn, &session, newTestClientTLSConfig(roots), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	request := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "https", Host: protocol.URLHost, Path: protocol.URLPath},
		Header: make(http.Header),
	}
	protocol.AuthRequestToHeader(request.Header, protocol.AuthRequest{Auth: testPassword})
	response, err := transport.RoundTrip(request.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode == protocol.StatusAuthOK {
		t.Fatal("server accepted a zero client bandwidth it is configured to ignore")
	}
	defer session.CloseWithError(0, "")
	timers.expireUntilClosed(t, session)
}

func TestSessionIdleCloseRefusesNewFlows(t *testing.T) {
	t.Parallel()
	session, timers := newIdleTestSession(t, time.Hour)
	session.startIdleTimer()
	timers.next(t)()
	if session.acquireFlow() {
		t.Fatal("session admitted a flow after its idle close")
	}
}

func TestSessionIdleTimerIgnoresSupersededPeriod(t *testing.T) {
	t.Parallel()
	session, timers := newIdleTestSession(t, time.Hour)
	session.startIdleTimer()
	superseded := timers.next(t)
	session.acquireFlow()
	session.releaseFlow()
	current := timers.next(t)

	superseded()
	select {
	case <-session.connDone:
		t.Fatal("timer of a superseded idle period closed the session")
	default:
	}
	current()
	select {
	case <-session.connDone:
	default:
		t.Fatal("timer of the current idle period did not close the session")
	}
}

func TestSessionIdleTimeoutDisabled(t *testing.T) {
	t.Parallel()
	session, timers := newIdleTestSession(t, 0)
	session.startIdleTimer()
	if !session.acquireFlow() {
		t.Fatal("session refused a flow")
	}
	session.releaseFlow()
	select {
	case <-timers.armed:
		t.Fatal("idle timer armed with SessionIdleTimeout disabled")
	default:
	}
}

// newIdleTestSession returns a session on a live connection whose idle timers
// the test fires.
func newIdleTestSession(t *testing.T, idleTimeout time.Duration) (*serverSession[int], *idleTimers) {
	t.Helper()
	_, client := startIdleTestPair(t, ServiceOptions{})
	dialEcho(t, client).Close()
	timers := newIdleTimers()
	session := &serverSession[int]{
		Service: &Service[int]{
			logger:             logger.NOP(),
			sessionIdleTimeout: idleTimeout,
			idleAfterFunc:      timers.afterFunc,
		},
		quicConn: currentQUICConn(t, client),
		connDone: make(chan struct{}),
	}
	t.Cleanup(session.stopIdleTimer)
	return session, timers
}

// idleTimers replaces a service's idle timers so that tests fire them.
type idleTimers struct {
	armed chan func()
}

func newIdleTimers() *idleTimers {
	return &idleTimers{armed: make(chan func(), 64)}
}

func (m *idleTimers) afterFunc(d time.Duration, f func()) *time.Timer {
	timer := time.NewTimer(d)
	m.armed <- func() {
		timer.Stop()
		f()
	}
	return timer
}

func (m *idleTimers) next(t *testing.T) func() {
	t.Helper()
	select {
	case f := <-m.armed:
		return f
	case <-time.After(5 * time.Second):
		t.Fatal("no idle timer was armed")
		return nil
	}
}

// expireUntilClosed fires each armed timer, superseded ones included, until
// conn closes.
func (m *idleTimers) expireUntilClosed(t *testing.T, conn *quic.Conn) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case f := <-m.armed:
			f()
		case <-conn.Context().Done():
			return
		case <-deadline:
			t.Fatal("idle session was not closed")
		}
	}
}

// startIdleTestPair starts a service on loopback with options and returns its
// idle timers and a client for it.
func startIdleTestPair(t *testing.T, options ServiceOptions) (*idleTimers, *Client) {
	t.Helper()
	address, roots, timers := startIdleTestService(t, options)
	client, err := NewClient(ClientOptions{
		Context:       t.Context(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: address,
		Password:      testPassword,
		TLSConfig:     newTestClientTLSConfig(roots),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(net.ErrClosed) })
	return timers, client
}

// startIdleTestService starts an echo service on loopback with options and
// returns its address, the roots that verify its certificate, and its idle
// timers.
func startIdleTestService(t *testing.T, options ServiceOptions) (M.Socksaddr, *x509.CertPool, *idleTimers) {
	t.Helper()
	certificate := newTestCertificate(t)
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	options.Context = t.Context()
	options.Logger = logger.NOP()
	options.TLSConfig = &testTLSConfig{config: &tls.Config{Certificates: []tls.Certificate{certificate}}}
	if options.Handler == nil {
		options.Handler = echoHandler{}
	}
	if options.UDPTimeout == 0 {
		options.UDPTimeout = time.Minute
	}
	service, err := NewService[int](options)
	if err != nil {
		t.Fatal(err)
	}
	timers := newIdleTimers()
	service.idleAfterFunc = timers.afterFunc
	service.UpdateUsers([]int{1}, []string{testPassword})
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	err = service.Start(listener)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		service.Close()
		listener.Close()
	})
	return M.SocksaddrFromNet(listener.LocalAddr()), roots, timers
}

func newTestClientTLSConfig(roots *x509.CertPool) *testTLSConfig {
	return &testTLSConfig{config: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{http3.NextProtoH3}}}
}

func dialEcho(t *testing.T, client *Client) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := client.DialConn(ctx, echoAddress)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn)
	return conn
}

func echo(t *testing.T, conn net.Conn) {
	t.Helper()
	_, err := conn.Write([]byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadFull(conn, make([]byte, 4))
	if err != nil {
		t.Fatal(err)
	}
}

func echoPacket(t *testing.T, conn net.PacketConn) {
	t.Helper()
	_, err := conn.WriteTo([]byte("ping"), echoAddress.UDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, err = conn.ReadFrom(make([]byte, 4))
	if err != nil {
		t.Fatal(err)
	}
}

func currentQUICConn(t *testing.T, client *Client) *quic.Conn {
	t.Helper()
	client.connAccess.Lock()
	defer client.connAccess.Unlock()
	if client.conn == nil {
		t.Fatal("client has no session")
	}
	return client.conn.quicConn
}

// echoHandler echoes every flow, and sends each UDP session to packetConns
// when it is set.
type echoHandler struct {
	packetConns chan<- N.PacketConn
}

func (echoHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
}

func (h echoHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	if h.packetConns != nil {
		h.packetConns <- conn
	}
	go func() {
		defer conn.Close()
		for {
			buffer := buf.NewPacket()
			destination, err := conn.ReadPacket(buffer)
			if err != nil {
				buffer.Release()
				return
			}
			err = conn.WritePacket(buffer, destination)
			if err != nil {
				return
			}
		}
	}()
}

func newTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type testTLSConfig struct {
	config *tls.Config
}

func (c *testTLSConfig) ServerName() string                  { return c.config.ServerName }
func (c *testTLSConfig) SetServerName(serverName string)     { c.config.ServerName = serverName }
func (c *testTLSConfig) NextProtos() []string                { return c.config.NextProtos }
func (c *testTLSConfig) SetNextProtos(nextProto []string)    { c.config.NextProtos = nextProto }
func (c *testTLSConfig) HandshakeTimeout() time.Duration     { return 0 }
func (c *testTLSConfig) SetHandshakeTimeout(time.Duration)   {}
func (c *testTLSConfig) STDConfig() (*aTLS.STDConfig, error) { return c.config, nil }
func (c *testTLSConfig) Clone() aTLS.Config                  { return &testTLSConfig{config: c.config.Clone()} }
func (c *testTLSConfig) Start() error                        { return nil }
func (c *testTLSConfig) Close() error                        { return nil }

func (c *testTLSConfig) Client(conn net.Conn) (aTLS.Conn, error) {
	return tls.Client(conn, c.config), nil
}

func (c *testTLSConfig) Server(conn net.Conn) (aTLS.Conn, error) {
	return tls.Server(conn, c.config), nil
}
