package reality

import (
	"errors"
	"sync/atomic"

	"golang.org/x/crypto/cryptobyte"
)

// ClientStack selects an alternative stream TLS client implementation. It is
// immutable and may be shared by configurations and concurrent connections.
// Use a constructor such as Chrome159 to select a stack.
type ClientStack struct {
	prepareHello       func(*Conn, *clientHelloMsg) (*keySharePrivateKeys, error)
	prepareECHOuter    func(*Conn, *clientHelloMsg)
	echSuites          func(EchConfig) []EchCipher
	retryHello         func(outer, inner *clientHelloMsg, selectedGroup bool)
	validateMessage    func(*Conn, handshakeMessage, []byte) (alert, error)
	peerVersion        func(*serverHelloMsg) uint16
	handshakeLimit     func(*Conn) int
	decodeCertificate  func([]byte) (*certificateMsgTLS13, alert, error)
	clientExtensions   func(*Conn) handshakeMessage
	selectAlert        func(clientAlertReason, alert) alert
	closeAfterAlert    func(*Conn)
	close              func(*Conn) error
	deferKeyUpdate     bool
	postHandshakeLimit int
}

// Shared by the retry and both ECH hellos. The fields hook receives a shallow copy
// so wire-only values do not become valid negotiation choices.
type clientHelloWire struct {
	retryKeyShare bool
	fields        func(*clientHelloMsg)
	extensions    func(*clientHelloMsg, []rawExtension, bool) ([]rawExtension, error)
}

type clientStackState struct {
	initialKeys         map[CurveID]*keySharePrivateKeys
	encryptedExtensions handshakeMessage
	keyUpdatePending    bool // guarded by out
	closing             atomic.Bool
}

type clientAlertReason uint8

const (
	clientAlertGeneral clientAlertReason = iota
	clientAlertInvalidALPN
	clientAlertInvalidLegacyServerHello
	clientAlertMissingKeyShare
	clientAlertMalformedAlert
)

func (c *Conn) clientStack() *ClientStack {
	if c.isClient && c.config != nil && c.quic == nil && c.config.ClientStack != nil && c.config.ClientStack.prepareHello != nil {
		return c.config.ClientStack
	}
	return nil
}

func (c *Conn) clientAlert(reason clientAlertReason, fallback alert) alert {
	if stack := c.clientStack(); stack != nil && stack.selectAlert != nil {
		return stack.selectAlert(reason, fallback)
	}
	return fallback
}

func parseClientStackExtensions(s cryptobyte.String) ([]rawExtension, error) {
	var extensions []rawExtension
	for !s.Empty() {
		var ext rawExtension
		if !s.ReadUint16(&ext.extType) || !readUint16LengthPrefixed(&s, &ext.data) {
			return nil, errors.New("tls: malformed extensions")
		}
		extensions = append(extensions, ext)
	}
	return extensions, nil
}

func marshalClientStackExtensions(m *clientHelloMsg, data []byte, encodedInner bool) ([]byte, error) {
	extensions, err := parseClientStackExtensions(data)
	if err != nil {
		return nil, err
	}
	extensions, err = m.wire.extensions(m, extensions, encodedInner)
	if err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	for _, ext := range extensions {
		b.AddUint16(ext.extType)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ext.data) })
	}
	return b.Bytes()
}

func (c *Conn) flushClientKeyUpdateLocked() error {
	if !c.stackState.keyUpdatePending {
		return nil
	}
	c.stackState.keyUpdatePending = false
	msg := &keyUpdateMsg{}
	raw, err := msg.marshal()
	if err != nil {
		return err
	}
	if _, err := c.writeRecordLocked(recordTypeHandshake, raw); err != nil {
		return err
	}
	suite := cipherSuiteTLS13ByID(c.cipherSuite)
	c.setWriteTrafficSecret(suite, QUICEncryptionLevelInitial, suite.nextTrafficSecret(c.out.trafficSecret))
	return nil
}

// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/include/openssl/ssl3.h (SSL3_MT_COMPRESSED_CERTIFICATE)
const typeCompressedCertificate = 25

type clientStackMessage []byte

func (m *clientStackMessage) marshal() ([]byte, error) { return *m, nil }

func (m *clientStackMessage) unmarshal(data []byte) bool {
	*m = data
	return true
}

func (c *Conn) handleClientKeyUpdate(suite *cipherSuiteTLS13, msg *keyUpdateMsg) error {
	if msg.updateRequested {
		c.out.Lock()
		defer c.out.Unlock()
	}
	if err := c.setReadTrafficSecret(suite, QUICEncryptionLevelInitial,
		suite.nextTrafficSecret(c.in.trafficSecret), msg.updateRequested); err != nil {
		return err
	}
	if msg.updateRequested {
		c.stackState.keyUpdatePending = true
	}
	return nil
}
