package reality

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/xtls/reality/fips140tls"
	"golang.org/x/crypto/cryptobyte"
)

// Chrome159 selects the Chromium 159.0.8154.59 desktop TCP TLS client using
// its compiled-in Chrome Root Store IDs and default feature settings. The IDs
// are advertised on the wire. Certificate trust still comes from Config.
//
// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/DEPS#345 (boringssl_revision)
func Chrome159() *ClientStack {
	return &ClientStack{
		prepareHello:      chrome159PrepareHello,
		prepareECHOuter:   chrome159PrepareECHOuter,
		echSuites:         chrome159ECHSuites,
		retryHello:        chrome159RetryHello,
		validateMessage:   chrome159ValidateMessage,
		peerVersion:       chrome159PeerVersion,
		handshakeLimit:    chrome159HandshakeLimit,
		decodeCertificate: chrome159DecodeCertificate,
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/s3_both.cc#93 (tls_add_message)
		clientExtensions: func(c *Conn) handshakeMessage { return c.stackState.encryptedExtensions },
		selectAlert:      chrome159Alert,
		closeAfterAlert:  chrome159CloseAfterAlert,
		// Chromium Disconnect closes the underlying stream without SSL_shutdown.
		// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#397 (SSLClientSocketImpl::Disconnect)
		close: func(c *Conn) error { return c.conn.Close() },
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_both.cc#38 (kMaxKeyUpdates, tls13_receive_key_update)
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/s3_pkt.cc#167 (do_tls_write)
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_both.cc#680 (tls13_add_key_update, tls13_receive_key_update)
		deferKeyUpdate: true,
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_both.cc#740 (tls13_post_handshake)
		postHandshakeLimit: 32,
	}
}

const (
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/include/openssl/tls1.h#73 (TLSEXT_TYPE_cert_compression, TLSEXT_cert_compression_brotli, TLSEXT_TYPE_application_settings, TLSEXT_TYPE_trust_anchors)
	chrome159CompressCertificate = 0x001b
	chrome159Brotli              = 2
	chrome159ALPS                = 0x44cd
	chrome159TrustAnchors        = 0xca34
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/include/openssl/ssl.h#5406 (SSL_MAX_CERT_LIST_DEFAULT)
	chrome159MaxCertList = 100 * 1024
)

// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#678 (SSLClientSocketImpl::Init)
// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#846 (SSL_set_shed_handshake_config)
func chrome159PrepareHello(c *Conn, hello *clientHelloMsg) (*keySharePrivateKeys, error) {
	if fips140tls.Required() {
		return nil, errors.New("tls: Chrome159 is unavailable in FIPS 140-only mode")
	}

	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#752 (SSLClientSocketImpl::Init, minimum version and kVerifyPrefs)
	hello.supportedVersions = slices.DeleteFunc(hello.supportedVersions, func(v uint16) bool { return v < VersionTLS12 })
	if len(hello.supportedVersions) == 0 {
		return nil, errors.New("tls: Chrome159 requires TLS 1.2 or TLS 1.3")
	}
	maxVersion := hello.supportedVersions[0]
	hello.supportedSignatureAlgorithms = []SignatureScheme{
		ECDSAWithP256AndSHA256, PSSWithSHA256, PKCS1WithSHA256,
		ECDSAWithP384AndSHA384, PSSWithSHA384, PKCS1WithSHA384,
		PSSWithSHA512, PKCS1WithSHA512,
	}
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#338 (tls12_add_verify_sigalgs)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#352 (tls12_check_peer_sigalg)
	if maxVersion >= VersionTLS13 {
		hello.supportedSignatureAlgorithms = slices.Insert(hello.supportedSignatureAlgorithms, 0, MLDSA44, MLDSA65, MLDSA87)
	}
	hello.supportedSignatureAlgorithmsCert = nil

	// ALPN is part of TLS. Honor an explicit NextProtos (including an empty
	// slice). For the desktop default, Chromium also supplies empty h2 ALPS.
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/http/http_network_session.cc#201 (HttpNetworkSession::HttpNetworkSession)
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#812 (SSLClientSocketImpl::Init)
	if c.config.NextProtos == nil {
		hello.alpnProtocols = []string{"h2", "http/1.1"}
	}

	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/ssl/ssl_config_service.cc#20 (kDefaultSSLSupportedGroups)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2726 (ext_supported_groups_add_clienthello)
	hello.supportedCurves = slices.DeleteFunc(
		[]CurveID{X25519MLKEM768, X25519, CurveP256, CurveP384},
		func(group CurveID) bool {
			return (maxVersion < VersionTLS13 && group == X25519MLKEM768) ||
				(len(c.config.CurvePreferences) > 0 && !slices.Contains(c.config.CurvePreferences, group))
		})
	if len(hello.supportedCurves) == 0 {
		return nil, errors.New("tls: Chrome159 has no configured key exchange groups")
	}

	hello.cipherSuites = nil
	realECH := c.config.EncryptedClientHelloConfigList != nil
	chrome159Legacy(c, hello, !realECH && slices.Contains(hello.supportedVersions, VersionTLS12))

	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/ssl_cipher.cc#1283 (ssl_create_default_tls13_cipher_list)
	var primary *keySharePrivateKeys
	if maxVersion == VersionTLS13 {
		ciphers := []uint16{TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256}
		if !hasAESGCMHardwareSupport {
			ciphers = []uint16{TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384}
		}
		hello.cipherSuites = append(ciphers, hello.cipherSuites...)
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2244 (ext_psk_key_exchange_modes_add_clienthello)
		hello.pskModes = []uint8{pskModeDHE}

		// BoringSSL generates distinct X25519 keys for the two shares.
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2396 (ssl_setup_key_shares)
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2483 (ssl_setup_key_shares)
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/ssl_key_share.cc#196 (X25519MLKEM768KeyShare::Generate)
		groups := hello.supportedCurves[:1]
		if groups[0] == X25519MLKEM768 && slices.Contains(hello.supportedCurves, X25519) {
			groups = hello.supportedCurves[:2]
		}
		c.stackState.initialKeys = make(map[CurveID]*keySharePrivateKeys, len(groups))
		for _, group := range groups {
			exchange, err := keyExchangeForCurveID(group)
			if err != nil {
				return nil, err
			}
			keys, shares, err := exchange.keyShares(c.config.rand())
			if err != nil {
				return nil, err
			}
			hello.keyShares = append(hello.keyShares, shares[0])
			c.stackState.initialKeys[group] = keys
		}
		primary = c.stackState.initialKeys[groups[0]]
	}
	if len(hello.cipherSuites) == 0 {
		return nil, errors.New("tls: Chrome159 has no configured cipher suites")
	}

	wire, err := newChrome159Wire(c.config.rand(), hello, c.handshakes == 0)
	if err != nil {
		return nil, err
	}
	wire.compressVersions = c.config.MinVersion >= VersionTLS13
	hello.wire = &clientHelloWire{fields: wire.fields, extensions: wire.extensions}
	if maxVersion == VersionTLS13 && !realECH {
		hello.encryptedClientHello, err = chrome159ECHGrease(c.config.rand(), wire.seed[6])
		if err != nil {
			return nil, err
		}
	}
	return primary, nil
}

func chrome159Legacy(c *Conn, hello *clientHelloMsg, enabled bool) {
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#697 (ext_ri_add_clienthello, ext_ems_add_clienthello, ext_ticket_add_clienthello, ext_ec_point_add_clienthello)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#939 (ext_ticket_add_clienthello)
	hello.ticketSupported = enabled && !c.config.SessionTicketsDisabled
	hello.secureRenegotiationSupported = enabled
	hello.extendedMasterSecret = enabled
	if !enabled {
		hello.supportedPoints = nil
		return
	}
	hello.supportedPoints = []uint8{pointFormatUncompressed}

	// ALL:!aPSK:!ECDSA+SHA1:!3DES. BoringSSL's ALL excludes deprecated suites.
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#770 (SSLClientSocketImpl::Init)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/ssl_cipher.cc#1143 (ssl_create_cipher_list, ssl_cipher_is_deprecated)
	aes := []uint16{
		TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	chacha := []uint16{TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}
	if hasAESGCMHardwareSupport {
		hello.cipherSuites = append(hello.cipherSuites, aes...)
		hello.cipherSuites = append(hello.cipherSuites, chacha...)
	} else {
		hello.cipherSuites = append(hello.cipherSuites, chacha...)
		hello.cipherSuites = append(hello.cipherSuites, aes...)
	}
	hello.cipherSuites = append(hello.cipherSuites,
		TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_GCM_SHA384,
		TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_256_CBC_SHA)
	if c.config.CipherSuites != nil {
		hello.cipherSuites = slices.DeleteFunc(hello.cipherSuites, func(id uint16) bool {
			return cipherSuiteTLS13ByID(id) == nil && !slices.Contains(c.config.CipherSuites, id)
		})
	}
}

func chrome159PrepareECHOuter(c *Conn, outer *clientHelloMsg) {
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/handshake_client.cc#86 (ssl_write_client_cipher_list)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#1989 (should_offer_psk, ext_pre_shared_key_add_clienthello)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#1972 (should_offer_psk)
	outer.pskIdentities = nil
	outer.pskBinders = nil
	outer.encryptedClientHello = nil
	if c.config.MinVersion == 0 {
		outer.supportedVersions = append(outer.supportedVersions, VersionTLS12)
		chrome159Legacy(c, outer, true)
	}
}

// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_client.cc#364 (do_send_second_client_hello)
func chrome159RetryHello(outer, inner *clientHelloMsg, selectedGroup bool) {
	// Cookie and key_share are compressed against the same bytes in the outer hello.
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2701 (ext_cookie_add_clienthello)
	outer.cookie = inner.cookie
	outer.wire.retryKeyShare = selectedGroup
}

// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/encrypted_client_hello.cc#653 (ssl_select_ech_config)
func chrome159ECHSuites(ec EchConfig) []EchCipher {
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/encrypted_client_hello.cc#622 (select_ech_cipher_suite, ssl_select_ech_config)
	if ec.KemID != 0x0020 { // DHKEM(X25519, HKDF-SHA256)
		return nil
	}
	var selected []EchCipher
	for _, suite := range ec.SymmetricCipherSuite {
		if suite.KDFID != 1 || suite.AEADID < 1 || suite.AEADID > 3 {
			continue
		}
		if !hasAESGCMHardwareSupport && suite.AEADID == 3 {
			return []EchCipher{suite}
		}
		if len(selected) == 0 {
			selected = []EchCipher{suite}
		}
	}
	return selected
}

type chrome159Wire struct {
	seed    [8]byte
	order   []uint16
	hasALPS bool
	// SupportedVersions is compressible only when the outer also requires TLS 1.3.
	compressVersions bool
}

func newChrome159Wire(random io.Reader, hello *clientHelloMsg, initial bool) (*chrome159Wire, error) {
	// The list is the subset of kExtensions emitted by this configuration,
	// including the retry cookie. Its random relative order is stable for
	// this handshake, including the outer, inner and retried ClientHellos.
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#4077 (kExtensions, ssl_setup_extension_permutation)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#4333 (ssl_setup_extension_permutation)
	w := &chrome159Wire{
		order: []uint16{
			extensionServerName, extensionEncryptedClientHello, extensionExtendedMasterSecret,
			extensionRenegotiationInfo, extensionSupportedCurves, extensionSupportedPoints,
			extensionSessionTicket, extensionALPN, extensionStatusRequest,
			extensionSignatureAlgorithms, extensionSCT, extensionKeyShare,
			extensionPSKModes, extensionSupportedVersions, extensionCookie,
			chrome159CompressCertificate, chrome159ALPS, chrome159TrustAnchors,
		},
		hasALPS: initial && hello.supportedVersions[0] == VersionTLS13 && slices.Contains(hello.alpnProtocols, "h2"),
	}
	entropy := make([]byte, len(w.seed)+4*(len(w.order)-1))
	if _, err := io.ReadFull(random, entropy); err != nil {
		return nil, err
	}
	copy(w.seed[:], entropy)
	for i := len(w.order) - 1; i > 0; i-- {
		j := int(binary.LittleEndian.Uint32(entropy[len(w.seed)+(i-1)*4:]) % uint32(i+1))
		w.order[i], w.order[j] = w.order[j], w.order[i]
	}
	return w, nil
}

func (w *chrome159Wire) grease(index int) uint16 {
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/internal.h#1710 (ssl_grease_index_t)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/handshake.cc#371 (grease_index_to_value, ssl_get_grease_value)
	v := uint16(w.seed[index]&0xf0|0x0a) * 0x0101
	if index == 3 && v == w.grease(2) {
		v ^= 0x1010
	}
	return v
}

func (w *chrome159Wire) fields(m *clientHelloMsg) {
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/handshake_client.cc#388 (do_start_connect, compatibility session ID)
	if m.supportedVersions[0] < VersionTLS13 && len(m.sessionTicket) == 0 {
		m.sessionId = nil
	}
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/handshake_client.cc#86 (ssl_write_client_cipher_list)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2726 (ext_supported_groups_add_clienthello)
	m.cipherSuites = append([]uint16{w.grease(0)}, m.cipherSuites...)
	m.supportedCurves = append([]CurveID{CurveID(w.grease(1))}, m.supportedCurves...)
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#210 (SSL_CTX_set_grease_enabled)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#1016 (ext_sigalgs_add_clienthello)
	m.supportedSignatureAlgorithms = append([]SignatureScheme{SignatureScheme(w.grease(7))}, m.supportedSignatureAlgorithms...)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2658 (ext_supported_versions_add_clienthello)
	if m.supportedVersions[0] == VersionTLS13 {
		m.supportedVersions = append([]uint16{w.grease(4)}, m.supportedVersions...)
	} else {
		m.supportedVersions = nil
	}
	// HRR with a selected group discards the GREASE share. HRR with only a
	// cookie keeps the original shares. Track the former with the retry hook.
	if len(m.keyShares) > 0 && !m.wire.retryKeyShare {
		m.keyShares = append([]keyShare{{CurveID(w.grease(1)), []byte{0}}}, m.keyShares...)
	}
}

func (w *chrome159Wire) extensions(m *clientHelloMsg, base []rawExtension, encodedInner bool) ([]rawExtension, error) {
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/ssl/cert_compression.cc#45 (ConfigureCertificateCompression)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#3321 (cert_compression_add_clienthello)
	base = append(base, rawExtension{chrome159CompressCertificate, []byte{2, 0, chrome159Brotli}})
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/base/features.cc#484 (kUseNewAlpsCodepointHttp2)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#3651 (ext_alps_add_clienthello_impl)
	if w.hasALPS {
		base = append(base, rawExtension{chrome159ALPS, []byte{0, 3, 2, 'h', '2'}})
	}
	base = append(base, rawExtension{chrome159TrustAnchors, []byte(chrome159TrustAnchorList)})
	// 0x12e0 is server_padding, disabled in this Chrome release by default.
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/base/features.cc#1064 (kAddTLSServerHandshakePadding)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2860 (ext_server_padding_add_clienthello)

	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#4381 (ssl_add_clienthello_tlsext_inner, ssl_add_clienthello_tlsext)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#4489 (ssl_add_clienthello_tlsext)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/handshake_client.cc#138 (ssl_write_client_hello_without_extensions)
	inner := bytes.Equal(m.encryptedClientHello, []byte{byte(innerECHExt)})
	clear := make([]rawExtension, 0, len(base)+2)
	shared := []rawExtension{{w.grease(2), nil}}
	for _, id := range w.order {
		i := slices.IndexFunc(base, func(ext rawExtension) bool { return ext.extType == id })
		if i < 0 {
			continue
		}
		ext := base[i]
		if inner && (id == extensionServerName || id == extensionEncryptedClientHello ||
			(id == extensionSupportedVersions && !w.compressVersions)) {
			clear = append(clear, ext)
		} else {
			shared = append(shared, ext)
		}
	}
	shared = append(shared, rawExtension{w.grease(3), []byte{0}})
	if inner && encodedInner {
		references := make([]byte, 1, 1+2*len(shared))
		for _, ext := range shared {
			references = binary.BigEndian.AppendUint16(references, ext.extType)
		}
		references[0] = byte(len(references) - 1)
		clear = append(clear, rawExtension{extensionECHOuterExtensions, references})
	} else {
		clear = append(clear, shared...)
	}
	if i := slices.IndexFunc(base, func(ext rawExtension) bool { return ext.extType == extensionPreSharedKey }); i >= 0 {
		clear = append(clear, base[i])
	}
	return clear, nil
}

func chrome159ECHGrease(random io.Reader, configID byte) ([]byte, error) {
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#1821 (SSLClientSocketImpl::ConfigureEch)
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/encrypted_client_hello.cc#737 (setup_ech_grease)
	var seed [1]byte
	if _, err := io.ReadFull(random, seed[:]); err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().GenerateKey(random)
	if err != nil {
		return nil, err
	}
	aead := uint16(1) // AES-128-GCM
	if !hasAESGCMHardwareSupport {
		aead = 3 // ChaCha20-Poly1305
	}
	payload := make([]byte, 128+32*int(seed[0]&3)+16)
	if _, err := io.ReadFull(random, payload); err != nil {
		return nil, err
	}
	return generateOuterECHExt(configID, 1, aead, key.PublicKey().Bytes(), payload)
}

// GetTrustAnchorIDsFromCompiledInRootStore and EncodeTlsRequestedTrustAnchorIDList
// select and sort the TLS trust anchor IDs compiled into this desktop release.
// kVerifyMTCs defaults off. Component-provided updates can replace this list.
// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/chrome/browser/ssl/ssl_config_service_manager.cc#159 (SSLConfigServiceManager::SSLConfigServiceManager)
// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/data/ssl/chrome_root_store/root_store.textproto (trust_anchor_id)
// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/cert/internal/trust_store_chrome.cc#720 (GetTrustAnchorIDsFromCompiledInRootStore)
// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/cert/x509_util.cc#801 (EncodeTlsRequestedTrustAnchorIDList)
// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2975 (ext_trust_anchors_add_clienthello)
const chrome159TrustAnchorList = "\x00\xb8" +
	"\x05\x82\xdf\x13\x02\x01" + // 44947.2.1
	"\x05\x82\xdf\x13\x02\x06" + // 44947.2.6
	"\x05\x82\xdf\x13\x02\x0d" + // 44947.2.13
	"\x05\x82\xdf\x13\x02\x0e" + // 44947.2.14
	"\x05\x82\xdf\x13\x02\x0f" + // 44947.2.15
	"\x05\x82\xdf\x13\x02\x12" + // 44947.2.18
	"\x05\x82\xdf\x13\x02\x13" + // 44947.2.19
	"\x05\x82\xdf\x13\x02\x14" + // 44947.2.20
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x07" + // 52580.200109.1.7
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x08" + // 52580.200109.1.8
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x09" + // 52580.200109.1.9
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x0a" + // 52580.200109.1.10
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x0b" + // 52580.200109.1.11
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x0c" + // 52580.200109.1.12
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x0d" + // 52580.200109.1.13
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x12" + // 52580.200109.1.18
	"\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x13" + // 52580.200109.1.19
	"\x04\xd6\x79\x09\x01" + // 11129.9.1
	"\x04\xd6\x79\x09\x04" + // 11129.9.4
	"\x04\xd6\x79\x09\x05" + // 11129.9.5
	"\x04\xd6\x79\x09\x06" + // 11129.9.6
	"\x04\xd6\x79\x09\x07" + // 11129.9.7
	"\x04\xd6\x79\x09\x08" + // 11129.9.8
	"\x04\xd6\x79\x09\x0a" + // 11129.9.10
	"\x04\xd6\x79\x09\x0b" + // 11129.9.11
	"\x04\xd6\x79\x09\x0c" + // 11129.9.12
	"\x04\xd6\x79\x09\x0d" + // 11129.9.13
	"\x04\xd6\x79\x09\x0f" // 11129.9.15

func chrome159PeerVersion(hello *serverHelloMsg) uint16 {
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/handshake_client.cc#197 (parse_server_version)
	if hello.vers == VersionTLS12 && hello.supportedVersion != 0 {
		return hello.supportedVersion
	}
	return hello.vers
}

// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/s3_both.cc#408 (tls_get_message, tls_open_handshake)
func chrome159HandshakeLimit(c *Conn) int {
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/handshake.cc#135 (ssl_max_handshake_message_len)
	if c.isHandshakeComplete.Load() && c.vers < VersionTLS13 {
		return 0
	}
	return chrome159MaxCertList
}

func chrome159ValidateMessage(c *Conn, msg handshakeMessage, data []byte) (alert, error) {
	s := cryptobyte.String(data[4:])
	switch m := msg.(type) {
	case *serverHelloMsg:
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_client.cc#477 (do_read_server_hello)
		if chrome159PeerVersion(m) != VersionTLS13 && c.vers != VersionTLS13 {
			return 0, nil
		}
		s.Skip(2 + 32)
		skipUint8LengthPrefixed(&s)
		s.Skip(2 + 1)
		var list cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&list) {
			return alertDecodeError, errors.New("tls: missing ServerHello extensions")
		}
		exts, err := parseClientStackExtensions(list)
		if err != nil {
			return alertDecodeError, err
		}
		hrr := bytes.Equal(m.random, helloRetryRequestRandom)
		for _, ext := range exts {
			switch ext.extType {
			case extensionSupportedVersions, extensionKeyShare:
				continue
			case extensionPreSharedKey:
				if !hrr {
					continue
				}
			case extensionCookie:
				if hrr {
					continue
				}
			case extensionEncryptedClientHello:
				if hrr {
					// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_client.cc#142 (check_ech_confirmation)
					if len(ext.data) != 8 {
						return alertDecodeError, errors.New("tls: malformed HRR ECH confirmation")
					}
					continue
				}
			}
			return alertUnsupportedExtension, fmt.Errorf("tls: unexpected ServerHello extension %#x", ext.extType)
		}
	case *encryptedExtensionsMsg:
		var list cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&list) {
			return alertDecodeError, errors.New("tls: missing EncryptedExtensions list")
		}
		exts, err := parseClientStackExtensions(list)
		if err != nil {
			return alertDecodeError, err
		}
		for _, ext := range exts {
			// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#3707 (ext_alps_parse_serverhello_impl, ssl_check_serverhello_tlsext)
			switch ext.extType {
			case chrome159ALPS:
				if c.config.NextProtos != nil && !slices.Contains(c.config.NextProtos, "h2") {
					return alertUnsupportedExtension, errors.New("tls: server sent unsolicited application settings")
				}
				if m.alpnProtocol != "h2" {
					return alertIllegalParameter, errors.New("tls: server sent application settings for an incompatible ALPN")
				}
				// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_client.cc#931 (do_send_client_encrypted_extensions)
				reply := clientStackMessage{typeEncryptedExtensions, 0, 0, 6, 0, 4, 0x44, 0xcd, 0, 0}
				c.stackState.encryptedExtensions = &reply
			case extensionEncryptedClientHello:
				if c.echAccepted {
					return alertUnsupportedExtension, errors.New("tls: server sent ECH retry configs after accepting ECH")
				}
				// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#608 (ext_ech_parse_serverhello)
				if _, err := parseECHConfigList(ext.data); err != nil {
					return alertDecodeError, err
				}
			case chrome159TrustAnchors:
				// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#3069 (ext_trust_anchors_parse_serverhello)
				ids := cryptobyte.String(ext.data)
				var list cryptobyte.String
				if !ids.ReadUint16LengthPrefixed(&list) || list.Empty() || !ids.Empty() {
					return alertDecodeError, errors.New("tls: malformed trust anchor ID list")
				}
				for !list.Empty() {
					var id cryptobyte.String
					if !list.ReadUint8LengthPrefixed(&id) || !chrome159ValidTrustAnchorID(id) {
						return alertDecodeError, errors.New("tls: malformed trust anchor ID")
					}
				}
			case extensionALPN, extensionServerName:
			default:
				// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#4686 (ssl_scan_serverhello_tlsext)
				return alertUnsupportedExtension, fmt.Errorf("tls: unexpected EncryptedExtensions extension %#x", ext.extType)
			}
		}
	}
	return 0, nil
}

// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#2958 (ssl_is_valid_trust_anchor_id)
// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/crypto/bytestring/cbs.cc#768 (CBS_is_valid_asn1_oid)
func chrome159ValidTrustAnchorID(id []byte) bool {
	if len(id) == 0 || len(id) > 32 {
		return false
	}
	componentStart := true
	for _, b := range id {
		if componentStart && b == 0x80 {
			return false
		}
		componentStart = b&0x80 == 0
	}
	return componentStart
}

// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/include/openssl/ssl3.h (SSL3_MT_COMPRESSED_CERTIFICATE)
func chrome159DecodeCertificate(raw []byte) (*certificateMsgTLS13, alert, error) {
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_both.cc#111 (tls13_process_certificate)
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/ssl/cert_compression.cc#18 (DecompressBrotliCert)
	s := cryptobyte.String(raw[4:])
	var alg uint16
	var length uint32
	var compressed []byte
	if !s.ReadUint16(&alg) || !s.ReadUint24(&length) || !readUint24LengthPrefixed(&s, &compressed) || !s.Empty() {
		return nil, alertDecodeError, errors.New("tls: malformed CompressedCertificate")
	}
	if alg != chrome159Brotli || length > chrome159MaxCertList {
		return nil, alertIllegalParameter, errors.New("tls: invalid certificate compression algorithm or size")
	}
	reader := brotli.NewReader(bytes.NewReader(compressed))
	body, err := io.ReadAll(io.LimitReader(reader, int64(length)+1))
	if err != nil || len(body) != int(length) {
		return nil, alertDecodeError, errors.New("tls: Brotli certificate decompression failed")
	}
	cert := new(certificateMsgTLS13)
	data := append([]byte{typeCertificate, byte(length >> 16), byte(length >> 8), byte(length)}, body...)
	if !cert.unmarshal(data) {
		return nil, alertDecodeError, errors.New("tls: malformed decompressed Certificate")
	}
	return cert, 0, nil
}

func chrome159Alert(reason clientAlertReason, fallback alert) alert {
	switch reason {
	case clientAlertInvalidALPN:
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc#1404 (ext_alpn_parse_serverhello)
		return alertIllegalParameter
	case clientAlertInvalidLegacyServerHello:
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_client.cc#108 (parse_server_hello_tls13)
		return alertDecodeError
	case clientAlertMissingKeyShare:
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls13_client.cc#533 (do_read_server_hello)
		return alertMissingExtension
	case clientAlertMalformedAlert:
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/tls_record.cc#445 (tls_process_alert)
		return alertDecodeError
	}
	if fallback == alertBadCertificate {
		// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/handshake.cc#292 (ssl_verify_peer_cert, ssl_reverify_peer_cert)
		return alertCertificateUnknown
	}
	return fallback
}

func chrome159CloseAfterAlert(c *Conn) {
	// BoringSSL flushes the fatal alert; Chromium disconnects the stream.
	// https://boringssl.googlesource.com/boringssl/+/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/s3_pkt.cc#364 (tls_dispatch_alert)
	// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#397 (SSLClientSocketImpl::Disconnect)
	// Go may leave peer bytes queued in the TCP receive buffer. Half-close
	// first and bound the drain so the kernel can deliver FIN after the alert.
	c.stackState.closing.Store(true)
	if tcp, ok := c.conn.(interface{ CloseWrite() error }); ok && tcp.CloseWrite() == nil {
		_ = c.conn.SetReadDeadline(time.Now().Add(time.Second))
		go func() {
			c.in.Lock()
			defer c.in.Unlock()
			_, _ = io.Copy(io.Discard, c.conn)
			_ = c.conn.Close()
		}()
		return
	}
	_ = c.conn.Close()
}
