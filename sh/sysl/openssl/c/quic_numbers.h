// The numbers of OpenSSL 3.5's third-party QUIC TLS interface, for building against headers older
// than it. They are fixed by OpenSSL's ABI. Nothing reads them on such a library, where a QUIC
// connection is refused before it is made; they are here so that `quic.sysl` has a value for each.
//
// A header that has a number keeps its own.

#ifndef OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND
#define OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND 2001
#endif
#ifndef OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD
#define OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD 2002
#endif
#ifndef OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD
#define OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD 2003
#endif
#ifndef OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET
#define OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET 2004
#endif
#ifndef OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS
#define OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS 2005
#endif
#ifndef OSSL_FUNC_SSL_QUIC_TLS_ALERT
#define OSSL_FUNC_SSL_QUIC_TLS_ALERT 2006
#endif
#ifndef OSSL_RECORD_PROTECTION_LEVEL_NONE
#define OSSL_RECORD_PROTECTION_LEVEL_NONE 0
#endif
#ifndef OSSL_RECORD_PROTECTION_LEVEL_EARLY
#define OSSL_RECORD_PROTECTION_LEVEL_EARLY 1
#endif
#ifndef OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE
#define OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE 2
#endif
#ifndef OSSL_RECORD_PROTECTION_LEVEL_APPLICATION
#define OSSL_RECORD_PROTECTION_LEVEL_APPLICATION 3
#endif
