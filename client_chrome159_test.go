package reality

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/xtls/reality/tls13"
	"golang.org/x/crypto/cryptobyte"
)

const chrome159TestName = "private.example"

func TestClientStackNil(t *testing.T) {
	cfg := &Config{ServerName: chrome159TestName, NextProtos: []string{"h2"}}
	if cfg.Clone().ClientStack != nil {
		t.Fatal("default Config.Clone enabled a client stack")
	}
	hello := chrome159TestHello(t, cfg)
	if len(hello.encryptedClientHello) != 0 || chrome159TestGREASE(hello.cipherSuites[0]) ||
		!slices.Equal(hello.cipherSuites, append(cfg.cipherSuites(hasAESGCMHardwareSupport), chrome159TestGoTLS13Ciphers()...)) ||
		!slices.Equal(hello.supportedCurves, cfg.curvePreferences(VersionTLS13)) ||
		!slices.Equal(hello.supportedSignatureAlgorithms, supportedSignatureAlgorithms(VersionTLS12, VersionTLS13)) ||
		len(hello.pskModes) != 0 {
		t.Fatalf("default ClientHello changed: %#v", hello)
	}
	cfg.ClientStack = Chrome159()
	if cfg.Clone().ClientStack != cfg.ClientStack {
		t.Fatal("Config.Clone lost the immutable stack")
	}

	cert, root := chrome159TestCert(t)
	cfg.ClientStack, cfg.RootCAs = nil, root
	server := &stdtls.Config{Certificates: []stdtls.Certificate{cert}}
	state, _ := chrome159StdHandshake(t, cfg, server)
	if !state.HandshakeComplete {
		t.Fatal("default client did not complete a standard handshake")
	}
}

func chrome159TestGoTLS13Ciphers() []uint16 {
	if hasAESGCMHardwareSupport {
		return defaultCipherSuitesTLS13
	}
	return defaultCipherSuitesTLS13NoAES
}

func TestChrome159ClientHello(t *testing.T) {
	cfg := &Config{ClientStack: Chrome159(), ServerName: chrome159TestName}
	wantCiphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
		0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	if !hasAESGCMHardwareSupport {
		wantCiphers = []uint16{0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	}
	wantSig := []SignatureScheme{0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	var orders [][]uint16
	for i := range 8 {
		h := chrome159TestHello(t, cfg)
		for _, grease := range []uint16{h.cipherSuites[0], uint16(h.supportedCurves[0]),
			h.supportedVersions[0], uint16(h.supportedSignatureAlgorithms[0])} {
			if !chrome159TestGREASE(grease) {
				t.Fatalf("expected GREASE, got %#x", grease)
			}
		}
		if !slices.Equal(h.cipherSuites[1:], wantCiphers) ||
			!slices.Equal(h.supportedCurves[1:], []CurveID{X25519MLKEM768, X25519, CurveP256, CurveP384}) ||
			!slices.Equal(h.supportedVersions[1:], []uint16{VersionTLS13, VersionTLS12}) ||
			!slices.Equal(h.supportedSignatureAlgorithms[1:], wantSig) {
			t.Fatalf("ClientHello lists: ciphers %x, groups %x, versions %x, signatures %x",
				h.cipherSuites, h.supportedCurves, h.supportedVersions, h.supportedSignatureAlgorithms)
		}
		if len(h.keyShares) != 3 || h.keyShares[0].group != h.supportedCurves[0] ||
			!bytes.Equal(h.keyShares[0].data, []byte{0}) ||
			h.keyShares[1].group != X25519MLKEM768 || len(h.keyShares[1].data) != 1216 ||
			h.keyShares[2].group != X25519 || len(h.keyShares[2].data) != 32 ||
			bytes.Equal(h.keyShares[1].data[1184:], h.keyShares[2].data) {
			t.Fatal("invalid GREASE or independent X25519 key shares")
		}
		exts := chrome159TestExtensions(t, h)
		last := exts[len(exts)-1]
		if !chrome159TestGREASE(exts[0].extType) || !chrome159TestGREASE(last.extType) ||
			exts[0].extType == last.extType || len(exts[0].data) != 0 || !bytes.Equal(last.data, []byte{0}) {
			t.Fatal("invalid GREASE extension placement or values")
		}
		ids := h.extensions[1 : len(h.extensions)-1]
		wantIDs := []uint16{0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 0x44cd, 0xca34, 0xfe0d, 0xff01}
		gotIDs := slices.Clone(ids)
		slices.Sort(gotIDs)
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("extension set %x, want %x", gotIDs, wantIDs)
		}
		if !bytes.Equal(chrome159TestExtension(exts, 27), []byte{2, 0, 2}) ||
			!bytes.Equal(chrome159TestExtension(exts, 0x44cd), []byte{0, 3, 2, 'h', '2'}) ||
			!slices.Equal(h.alpnProtocols, []string{"h2", "http/1.1"}) ||
			!bytes.Equal(h.pskModes, []byte{pskModeDHE}) || !h.ticketSupported {
			t.Fatal("invalid Brotli, ALPN, ALPS or ticket advertisement")
		}
		anchors := chrome159TestExtension(exts, 0xca34)
		idsList := cryptobyte.String(anchors)
		var list cryptobyte.String
		if !idsList.ReadUint16LengthPrefixed(&list) || !idsList.Empty() {
			t.Fatalf("invalid trust anchor list %x", anchors)
		}
		var previous []byte
		count := 0
		for !list.Empty() {
			var id []byte
			if !readUint8LengthPrefixed(&list, &id) || bytes.Compare(previous, id) >= 0 {
				t.Fatal("invalid or unsorted trust anchor ID")
			}
			previous = id
			count++
		}
		if count != 28 {
			t.Fatalf("compiled-in trust anchors: got %d, want 28", count)
		}
		if i == 0 || !slices.Equal(orders[0], ids) {
			orders = append(orders, ids)
		}
	}
	if len(orders) < 2 {
		t.Fatal("extension order did not vary across handshakes")
	}

	for bucket := range 4 {
		ext, err := chrome159ECHGrease(bytes.NewReader(bytes.Repeat([]byte{byte(bucket)}, 512)), 0x38)
		if err != nil {
			t.Fatal(err)
		}
		kind, suite, id, enc, payload, err := parseECHExt(ext)
		wantAEAD := uint16(1)
		if !hasAESGCMHardwareSupport {
			wantAEAD = 3
		}
		if err != nil || kind != outerECHExt || suite.KDFID != 1 || suite.AEADID != wantAEAD ||
			id != 0x38 || len(enc) != 32 || len(payload) != []int{144, 176, 208, 240}[bucket] || enc[31]&0x80 != 0 {
			t.Fatalf("invalid ECH GREASE bucket %d: %x (%v)", bucket, ext, err)
		}
	}
}

func TestChrome159TLS12AndResumption(t *testing.T) {
	cert, roots := chrome159TestCert(t)
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		t.Run(fmt.Sprintf("%04x", version), func(t *testing.T) {
			client := &Config{ClientStack: Chrome159(), ServerName: chrome159TestName, RootCAs: roots,
				ClientSessionCache: NewLRUClientSessionCache(2), MaxVersion: version}
			server := &stdtls.Config{Certificates: []stdtls.Certificate{cert}, MaxVersion: version}
			for i := range 2 {
				state, hellos := chrome159StdHandshake(t, client, server)
				if state.Version != version || state.DidResume != (i == 1) {
					t.Fatalf("round %d: version %#x, resumed %t", i, state.Version, state.DidResume)
				}
				h := hellos[0]
				if version == VersionTLS12 && (len(h.supportedVersions) != 0 || len(h.encryptedClientHello) != 0 ||
					slices.Contains(h.extensions, uint16(0x44cd)) || len(h.keyShares) != 0) {
					t.Fatalf("unexpected TLS 1.3 extensions in TLS 1.2-only hello: %x", h.extensions)
				}
				if version == VersionTLS12 && (len(h.sessionId) != 0) != (i == 1) {
					t.Fatalf("TLS 1.2 round %d: unexpected session ID %x", i, h.sessionId)
				}
				if version == VersionTLS13 {
					if len(h.encryptedClientHello) == 0 {
						t.Fatal("TLS 1.3 ClientHello omitted ECH GREASE")
					}
					hasPSK := slices.Contains(h.extensions, extensionPreSharedKey)
					if hasPSK != (i == 1) || (hasPSK && h.extensions[len(h.extensions)-1] != extensionPreSharedKey) {
						t.Fatalf("round %d: PSK missing, premature, or misplaced: %x", i, h.extensions)
					}
				}
			}
		})
	}
}

func TestChrome159ECH(t *testing.T) {
	cert, roots := chrome159TestCert(t)
	keys, list := chrome159TestECHConfig(t)
	for _, group := range []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519, stdtls.CurveP256} {
		t.Run(group.String(), func(t *testing.T) {
			client := &Config{ClientStack: Chrome159(), ServerName: chrome159TestName, RootCAs: roots,
				ClientSessionCache: NewLRUClientSessionCache(2), EncryptedClientHelloConfigList: list}
			if group == stdtls.X25519 {
				client.MinVersion = VersionTLS13
			}
			server := &stdtls.Config{Certificates: []stdtls.Certificate{cert}, CurvePreferences: []stdtls.CurveID{group},
				NextProtos: []string{"h2"}, EncryptedClientHelloKeys: []stdtls.EncryptedClientHelloKey{keys}}
			for i := range 2 {
				state, hellos := chrome159StdHandshake(t, client, server)
				if !state.ECHAccepted || state.ServerName != chrome159TestName || state.DidResume != (i == 1) {
					t.Fatalf("round %d: ECH %t, name %q, resumed %t", i, state.ECHAccepted, state.ServerName, state.DidResume)
				}
				wantHellos := 1
				if group == stdtls.CurveP256 {
					wantHellos = 2
				}
				if len(hellos) != wantHellos {
					t.Fatalf("got %d ClientHellos, want %d", len(hellos), wantHellos)
				}
				var recipient *hpke.Recipient
				for j, outer := range hellos {
					if outer.serverName != "public.example" || slices.Contains(outer.extensions, extensionPreSharedKey) ||
						slices.Contains(outer.extensions, extensionECHOuterExtensions) {
						t.Fatal("outer hello leaked inner SNI, PSK or compressed extension list")
					}
					_, suite, _, enc, payload, err := parseECHExt(outer.encryptedClientHello)
					if err != nil {
						t.Fatal(err)
					}
					if j == 0 {
						kem, _ := hpke.NewKEM(0x20)
						key, _ := kem.NewPrivateKey(keys.PrivateKey)
						kdf, _ := hpke.NewKDF(suite.KDFID)
						aead, _ := hpke.NewAEAD(suite.AEADID)
						recipient, err = hpke.NewRecipient(enc, key, kdf, aead, append([]byte("tls ech\x00"), keys.Config...))
						if err != nil {
							t.Fatal(err)
						}
					} else if len(enc) != 0 || len(outer.keyShares) != 1 || outer.keyShares[0].group != CurveP256 ||
						!slices.Equal(outer.extensions, hellos[0].extensions) {
						t.Fatalf("unexpected retry changes: extensions %x to %x, key shares %v, enc %x",
							hellos[0].extensions, outer.extensions, outer.keyShares, enc)
					}
					decoded, err := decryptECHPayload(recipient, outer.original, payload)
					if err != nil {
						t.Fatal(err)
					}
					innerExts := chrome159TestEncodedInnerExtensions(t, decoded)
					var compressed cryptobyte.String
					vector := cryptobyte.String(chrome159TestExtension(innerExts, 0xfd00))
					if !vector.ReadUint8LengthPrefixed(&compressed) || !vector.Empty() {
						t.Fatal("missing or malformed ech_outer_extensions")
					}
					var refs []uint16
					for !compressed.Empty() {
						var id uint16
						if !compressed.ReadUint16(&id) {
							t.Fatal("malformed compressed extension ID")
						}
						refs = append(refs, id)
					}
					for _, id := range []uint16{extensionALPN, extensionSCT, extensionKeyShare, extensionPSKModes, 27, 0x44cd, 0xca34} {
						if !slices.Contains(refs, id) {
							t.Fatalf("expected extension %#x in compressed list %x", id, refs)
						}
					}
					if slices.Contains(refs, extensionSupportedVersions) != (client.MinVersion == VersionTLS13) ||
						slices.Contains(refs, extensionServerName) || slices.Contains(refs, extensionPreSharedKey) ||
						refs[0] != outer.extensions[0] || refs[len(refs)-1] != outer.extensions[len(outer.extensions)-1] {
						t.Fatalf("unexpected compressed extensions %x", refs)
					}
					inner, err := decodeInnerClientHello(outer, decoded)
					if err != nil {
						t.Fatal(err)
					}
					if inner.serverName != chrome159TestName ||
						(len(inner.pskIdentities) != 0) != (i == 1) ||
						(i == 1 && innerExts[len(innerExts)-1].extType != extensionPreSharedKey) {
						t.Fatalf("incorrect reconstructed inner hello (round %d, hello %d)", i, j)
					}
				}
			}
		})
	}
}

func TestChrome159BrotliALPSAndKeyUpdate(t *testing.T) {
	cert, roots := chrome159TestCert(t)
	rawClient, rawServer := chrome159TCPPair(t)
	client := Client(rawClient, &Config{ClientStack: Chrome159(), ServerName: chrome159TestName, RootCAs: roots})
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- chrome159ExerciseServer(rawServer, cert)
	}()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if client.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("ALPN did not negotiate h2")
	}
	var data [1]byte
	if _, err := io.ReadFull(client, data[:]); err != nil || data[0] != 's' {
		t.Fatalf("reading after two KeyUpdates: %q, %v", data, err)
	}
	if _, err := client.Write([]byte{'c'}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(data[:]); err == nil {
		t.Fatal("client accepted a corrupt encrypted record")
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}

	// Verify the alerts for well-framed but unsupported and corrupt payloads.
	for _, tc := range []struct {
		alg    uint16
		length uint32
		want   alert
	}{
		{1, 10, alertIllegalParameter},
		{2, 102401, alertIllegalParameter},
		{2, 10, alertDecodeError},
	} {
		msg, err := chrome159CompressedMessage(tc.alg, tc.length, []byte{0xff})
		if err != nil {
			t.Fatal(err)
		}
		if _, got, err := chrome159DecodeCertificate(msg); got != tc.want || err == nil {
			t.Fatalf("compression algorithm %d length %d: got alert %v, error %v", tc.alg, tc.length, got, err)
		}
	}
}

func chrome159ExerciseServer(raw net.Conn, cert stdtls.Certificate) error {
	// Use the package's TLS 1.3 key schedule and records to exercise messages
	// that the standard library has no server API to produce.
	server := &Conn{conn: raw, config: &Config{
		Certificates:     []Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}},
		CurvePreferences: []CurveID{X25519}, NextProtos: []string{"h2"}, SessionTicketsDisabled: true,
	}}
	ctx := context.Background()
	hello, _, err := server.readClientHello(ctx)
	if err != nil {
		return err
	}
	hs := &serverHandshakeStateTLS13{c: server, ctx: ctx, clientHello: hello}
	if err := hs.processClientHello(); err != nil {
		return err
	}
	if err := hs.pickCertificate(); err != nil {
		return err
	}
	if err := transcriptMsg(hello, hs.transcript); err != nil {
		return err
	}
	if _, err := server.writeHandshakeRecord(hs.hello, hs.transcript); err != nil {
		return err
	}
	if err := hs.sendDummyChangeCipherSpec(); err != nil {
		return err
	}
	hs.handshakeSecret = tls13.NewEarlySecret(hs.suite.hash.New, nil).HandshakeSecret(hs.sharedKey)
	server.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, hs.handshakeSecret.ServerHandshakeTrafficSecret(hs.transcript))
	if err := server.setReadTrafficSecret(hs.suite, QUICEncryptionLevelHandshake,
		hs.handshakeSecret.ClientHandshakeTrafficSecret(hs.transcript), false); err != nil {
		return err
	}

	// ALPN h2 plus the new ALPS codepoint with opaque settings. The client
	// answers with an empty settings body under the same codepoint.
	exts := clientStackMessage{typeEncryptedExtensions, 0, 0, 16, 0, 14, 0, 16, 0, 5, 0, 3, 2, 'h', '2', 0x44, 0xcd, 0, 1, 0}
	if _, err := server.writeHandshakeRecord(&exts, hs.transcript); err != nil {
		return err
	}
	certMsg := &certificateMsgTLS13{certificate: *hs.cert}
	certRaw, err := certMsg.marshal()
	if err != nil {
		return err
	}
	var compressed bytes.Buffer
	writer := brotli.NewWriter(&compressed)
	if _, err := writer.Write(certRaw[4:]); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	msg, err := chrome159CompressedMessage(2, uint32(len(certRaw)-4), compressed.Bytes())
	if err != nil {
		return err
	}
	if _, err := server.writeHandshakeRecord(&msg, hs.transcript); err != nil {
		return err
	}
	signer := hs.cert.PrivateKey.(crypto.Signer)
	sig, err := crypto.SignMessage(signer, rand.Reader, signedMessage(serverSignatureContext, hs.transcript), crypto.SHA256)
	if err != nil {
		return err
	}
	if _, err := server.writeHandshakeRecord(&certificateVerifyMsg{
		hasSignatureAlgorithm: true, signatureAlgorithm: hs.sigAlg, signature: sig,
	}, hs.transcript); err != nil {
		return err
	}
	finished := &finishedMsg{verifyData: hs.suite.finishedHash(server.out.trafficSecret, hs.transcript)}
	if _, err := server.writeHandshakeRecord(finished, hs.transcript); err != nil {
		return err
	}
	master := hs.handshakeSecret.MasterSecret()
	hs.trafficSecret = master.ClientApplicationTrafficSecret(hs.transcript)
	server.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelApplication, master.ServerApplicationTrafficSecret(hs.transcript))
	// Inspect the exact reply before verifying Finished over that message.
	if err := server.readHandshakeBytes(4); err != nil {
		return err
	}
	want := []byte{typeEncryptedExtensions, 0, 0, 6, 0, 4, 0x44, 0xcd, 0, 0}
	if err := server.readHandshakeBytes(len(want)); err != nil {
		return err
	}
	if got := server.hand.Next(len(want)); !bytes.Equal(got, want) {
		return fmt.Errorf("client ALPS reply = %x, want %x", got, want)
	}
	if got, finishedLen := server.hand.Len(), 4+hs.suite.hash.Size(); got != finishedLen {
		return fmt.Errorf("after ALPS, the same TLS record contains %d handshake bytes, want %d for Finished", got, finishedLen)
	}
	hs.transcript.Write(want)
	hs.clientFinished = hs.suite.finishedHash(server.in.trafficSecret, hs.transcript)
	if err := hs.readClientFinished(); err != nil {
		return err
	}
	server.isHandshakeComplete.Store(true)

	for range 2 {
		if _, err := server.writeHandshakeRecord(&keyUpdateMsg{updateRequested: true}, nil); err != nil {
			return err
		}
		server.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelInitial, hs.suite.nextTrafficSecret(server.out.trafficSecret))
	}
	// The client is reading and must consume the updates without writing
	// anything, even when two requests arrive before its first write.
	if err := raw.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		return err
	}
	var one [1]byte
	if n, err := raw.Read(one[:]); n != 0 || !chrome159TestTimeout(err) {
		return fmt.Errorf("KeyUpdate response was sent eagerly: %x (%v)", one[:n], err)
	}
	if err := raw.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := server.writeRecord(recordTypeApplicationData, []byte{'s'}); err != nil {
		return err
	}
	update, err := server.readHandshake(nil)
	if err != nil {
		return err
	}
	if ku, ok := update.(*keyUpdateMsg); !ok || ku.updateRequested {
		return fmt.Errorf("expected one KeyUpdate acknowledgment, got %v", update)
	}
	if err := server.setReadTrafficSecret(hs.suite, QUICEncryptionLevelInitial, hs.suite.nextTrafficSecret(server.in.trafficSecret), false); err != nil {
		return err
	}
	if err := server.readRecord(); err != nil {
		return err
	}
	if got, err := io.ReadAll(&server.input); err != nil || !bytes.Equal(got, []byte{'c'}) {
		return fmt.Errorf("application record after KeyUpdate = %x", got)
	}
	// Send a complete ciphertext record with an invalid authentication tag.
	record := make([]byte, 5+17)
	record[0], record[1], record[2], record[4] = byte(recordTypeApplicationData), 3, 3, 17
	if _, err := raw.Write(record); err != nil {
		return err
	}
	if err := server.readRecord(); !errors.Is(err, alertBadRecordMAC) {
		return fmt.Errorf("corrupt ciphertext: expected bad_record_mac, got %v", err)
	}
	if n, err := raw.Read(one[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("corrupt ciphertext: expected FIN, got %d, %v", n, err)
	}
	return nil
}

func chrome159TestTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

func chrome159CompressedMessage(alg uint16, length uint32, compressed []byte) (clientStackMessage, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeCompressedCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(alg)
		b.AddUint24(length)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(compressed) })
	})
	return b.Bytes()
}

func TestChrome159AlertsAndFIN(t *testing.T) {
	for _, tc := range []struct {
		name   string
		want   alert
		alter  func(*serverHelloMsg)
		append []byte
	}{
		{"legacy session ID", alertDecodeError, func(h *serverHelloMsg) { h.sessionId[0] ^= 1 }, nil},
		{"legacy version", alertProtocolVersion, func(h *serverHelloMsg) { h.vers = VersionTLS11 }, nil},
		{"missing key share", alertMissingExtension, func(h *serverHelloMsg) { h.serverShare = keyShare{} }, nil},
		{"unoffered key share", alertIllegalParameter, func(h *serverHelloMsg) { h.serverShare.group = CurveP384 }, nil},
		{"unknown extension", alertUnsupportedExtension, nil, []byte{0x99, 0x99, 0, 0}},
		{"duplicate extension", alertDecodeError, nil, []byte{0, 43, 0, 2, 3, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := chrome159TCPPair(t)
			c := Client(left, &Config{ClientStack: Chrome159(), ServerName: chrome159TestName})
			errs := make(chan error, 1)
			go func() {
				errs <- c.Handshake()
			}()
			h := chrome159UnmarshalHello(t, chrome159ReadRecord(t, right, recordTypeHandshake))
			sh := &serverHelloMsg{vers: VersionTLS12, sessionId: h.sessionId, random: make([]byte, 32),
				supportedVersion: VersionTLS13, cipherSuite: TLS_AES_128_GCM_SHA256,
				serverShare: keyShare{group: X25519, data: make([]byte, 32)}}
			if tc.alter != nil {
				tc.alter(sh)
			}
			raw, err := sh.marshal()
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.append) > 0 {
				off := 4 + 2 + 32 + 1 + len(h.sessionId) + 2 + 1
				binary.BigEndian.PutUint16(raw[off:], binary.BigEndian.Uint16(raw[off:])+uint16(len(tc.append)))
				raw = append(raw, tc.append...)
				raw[3] = byte(len(raw) - 4)
			}
			record := []byte{byte(recordTypeHandshake), 3, 3, 0, byte(len(raw))}
			if _, err := right.Write(append(record, raw...)); err != nil {
				t.Fatal(err)
			}
			if got := chrome159ReadRecord(t, right, recordTypeAlert); !bytes.Equal(got, []byte{2, byte(tc.want)}) {
				t.Fatalf("alert = %x, want fatal %v", got, tc.want)
			}
			if err := <-errs; err == nil {
				t.Fatal("handshake accepted invalid ServerHello")
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			var b [1]byte
			if n, err := right.Read(b[:]); n != 0 || err != io.EOF {
				t.Fatalf("post-alert read = %d, %v, want FIN", n, err)
			}
		})
	}
}

func TestChrome159CertificateAlert(t *testing.T) {
	cert, roots := chrome159TestCert(t)
	left, right := chrome159TCPPair(t)
	// The chain is trusted, but the DNS name is wrong. This exercises the
	// certificate verifier, rather than a malformed Certificate message.
	client := Client(left, &Config{ClientStack: Chrome159(), ServerName: "wrong.example", RootCAs: roots})
	server := stdtls.Server(right, &stdtls.Config{Certificates: []stdtls.Certificate{cert}})
	result := make(chan error, 1)
	go func() { result <- server.Handshake() }()
	err := client.Handshake()
	var certErr *CertificateVerificationError
	if !errors.As(err, &certErr) {
		t.Fatalf("expected verification failure, got %v", err)
	}
	if err := <-result; err == nil || !strings.Contains(err.Error(), "unknown certificate") {
		t.Fatalf("expected certificate_unknown alert, got %v", err)
	}
}

func chrome159TestHello(t *testing.T, cfg *Config) *clientHelloMsg {
	t.Helper()
	hello, _, _, err := Client(nil, cfg).makeClientHello()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hello.marshal()
	if err != nil {
		t.Fatal(err)
	}
	return chrome159UnmarshalHello(t, raw)
}

func chrome159UnmarshalHello(t *testing.T, raw []byte) *clientHelloMsg {
	t.Helper()
	h := new(clientHelloMsg)
	if !h.unmarshal(raw) {
		t.Fatalf("could not parse ClientHello: %x", raw)
	}
	return h
}

func chrome159TestExtensions(t *testing.T, h *clientHelloMsg) []rawExtension {
	t.Helper()
	exts, err := extractRawExtensions(h)
	if err != nil {
		t.Fatal(err)
	}
	return exts
}

func chrome159TestEncodedInnerExtensions(t *testing.T, encoded []byte) []rawExtension {
	t.Helper()
	s := cryptobyte.String(encoded)
	var sid, exts cryptobyte.String
	if !s.Skip(2+32) || !s.ReadUint8LengthPrefixed(&sid) || !sid.Empty() ||
		!skipUint16LengthPrefixed(&s) || !skipUint8LengthPrefixed(&s) || !s.ReadUint16LengthPrefixed(&exts) {
		t.Fatal("invalid encoded ClientHelloInner")
	}
	out, err := parseClientStackExtensions(exts)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded)%32 != 0 || len(bytes.Trim(s, "\x00")) != 0 {
		t.Fatal("invalid ECH padding")
	}
	return out
}

func chrome159TestExtension(exts []rawExtension, id uint16) []byte {
	for _, ext := range exts {
		if ext.extType == id {
			return ext.data
		}
	}
	return nil
}

func chrome159TestGREASE(id uint16) bool { return id&0x0f0f == 0x0a0a && byte(id) == byte(id>>8) }

func chrome159TestCert(t *testing.T) (stdtls.Certificate, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{chrome159TestName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	x509Cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(x509Cert)
	return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, roots
}

func chrome159TestECHConfig(t *testing.T) (stdtls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b cryptobyte.Builder
	b.AddUint16(0xfe0d)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0x37)
		b.AddUint16(0x0020)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(1)
			b.AddUint16(1)
		})
		b.AddUint8(45)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("public.example")) })
		b.AddUint16(0)
	})
	config, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	list := binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	return stdtls.EncryptedClientHelloKey{Config: config, PrivateKey: key.Bytes()}, append(list, config...)
}

func chrome159TCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	for _, conn := range []*net.TCPConn{client, server} {
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	return client, server
}

type chrome159TraceConn struct {
	*net.TCPConn
	sent bytes.Buffer
}

func (c *chrome159TraceConn) Write(p []byte) (int, error) {
	n, err := c.TCPConn.Write(p)
	c.sent.Write(p[:n])
	return n, err
}

func chrome159StdHandshake(t *testing.T, clientConfig *Config, serverConfig *stdtls.Config) (ConnectionState, []*clientHelloMsg) {
	t.Helper()
	left, right := chrome159TCPPair(t)
	trace := &chrome159TraceConn{TCPConn: left}
	client := Client(trace, clientConfig)
	server := stdtls.Server(right, serverConfig)
	result := make(chan error, 1)
	go func() {
		_, err := server.Write([]byte{1})
		result <- err
	}()
	var one [1]byte
	_, clientErr := io.ReadFull(client, one[:])
	serverErr := <-result
	if clientErr != nil || serverErr != nil || one[0] != 1 {
		t.Fatalf("standard library loopback: client %v, server %v, data %x", clientErr, serverErr, one)
	}
	if state := server.ConnectionState(); state.ECHAccepted != client.ConnectionState().ECHAccepted ||
		state.DidResume != client.ConnectionState().DidResume {
		t.Fatalf("client and server disagree on handshake state: %+v", state)
	}
	var hellos []*clientHelloMsg
	var handshake []byte
	for trace.sent.Len() > 0 {
		header := trace.sent.Next(5)
		if len(header) != 5 {
			t.Fatal("partial record header")
		}
		payload := trace.sent.Next(int(binary.BigEndian.Uint16(header[3:])))
		if header[0] != byte(recordTypeHandshake) {
			continue
		}
		handshake = append(handshake, payload...)
		for len(handshake) >= 4 {
			size := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if len(handshake) < 4+size {
				break
			}
			if handshake[0] == typeClientHello {
				hellos = append(hellos, chrome159UnmarshalHello(t, slices.Clone(handshake[:4+size])))
			}
			handshake = handshake[4+size:]
		}
	}
	return client.ConnectionState(), hellos
}

func chrome159ReadRecord(t *testing.T, r io.Reader, typ recordType) []byte {
	t.Helper()
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		t.Fatal(err)
	}
	if header[0] != byte(typ) {
		t.Fatalf("record type = %d, want %d", header[0], typ)
	}
	p := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(r, p); err != nil {
		t.Fatal(err)
	}
	return p
}
