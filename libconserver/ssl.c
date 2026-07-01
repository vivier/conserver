/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 */

#include <compat.h>

#include <cutil.h>
#include <libconserver.h>

#if HAVE_OPENSSL
# include <openssl/opensslv.h>
# include <openssl/err.h>

CONSRESULT
ConsSetupSSL(CONSCONN *conn)
{
    char *ciphers;

    if (conn == (CONSCONN *)0)
	return CONS_ERR_SSL_INIT;

    if (conn->ssl_ctx != (SSL_CTX *)0)
	return CONS_OK;

# if OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_load_error_strings();
    if (!SSL_library_init()) {
	Error("SSL library initialization failed");
	return CONS_ERR_SSL_INIT;
    }
# endif

    if ((conn->ssl_ctx = SSL_CTX_new(TLS_method())) == (SSL_CTX *)0) {
	Error("Creating SSL context failed");
	return CONS_ERR_SSL_INIT;
    }
    if (SSL_CTX_set_default_verify_paths(conn->ssl_ctx) != 1) {
	Error("Could not load SSL default CA file and/or directory");
	return CONS_ERR_SSL_INIT;
    }
    if (conn->sslcacertificatefile != (char *)0 ||
	conn->sslcacertificatepath != (char *)0) {
	if (SSL_CTX_load_verify_locations
	    (conn->ssl_ctx, conn->sslcacertificatefile,
	     conn->sslcacertificatepath) != 1) {
	    if (conn->sslcacertificatefile != (char *)0)
		Error("Could not setup ca certificate file to '%s'",
		      conn->sslcacertificatefile);
	    if (conn->sslcacertificatepath != (char *)0)
		Error("Could not setup ca certificate path to '%s'",
		      conn->sslcacertificatepath);
	    return CONS_ERR_SSL_INIT;
	}
    }
    if (conn->sslcredentials != (char *)0) {
	if (SSL_CTX_use_certificate_chain_file
	    (conn->ssl_ctx, conn->sslcredentials) != 1) {
	    Error("Could not load SSL certificate from '%s'",
		  conn->sslcredentials);
	    return CONS_ERR_SSL_INIT;
	}
	if (SSL_CTX_use_PrivateKey_file
	    (conn->ssl_ctx, conn->sslcredentials, SSL_FILETYPE_PEM) != 1) {
	    Error("Could not load SSL private key from '%s'",
		  conn->sslcredentials);
	    return CONS_ERR_SSL_INIT;
	}
	ciphers = "ALL:!LOW:!EXP:!MD5:!aNULL:@STRENGTH";
    } else {
# if defined(REQ_SERVER_CERT)
	ciphers = "ALL:!LOW:!EXP:!MD5:!aNULL:@STRENGTH";
# else
	ciphers = "ALL:aNULL:!LOW:!EXP:!MD5:@STRENGTH" CIPHER_SEC0;
# endif
    }
    SSL_CTX_set_verify(conn->ssl_ctx, SSL_VERIFY_PEER, SSLVerifyCallback);
    SSL_CTX_set_options(conn->ssl_ctx,
			SSL_OP_ALL | SSL_OP_NO_SSLv2 |
			SSL_OP_SINGLE_DH_USE);
    SSL_CTX_set_mode(conn->ssl_ctx,
		     SSL_MODE_ENABLE_PARTIAL_WRITE |
		     SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
		     SSL_MODE_AUTO_RETRY);
    if (SSL_CTX_set_cipher_list(conn->ssl_ctx, ciphers) != 1) {
	Error("Setting SSL cipher list failed");
	return CONS_ERR_SSL_INIT;
    }
    return CONS_OK;
}

CONSRESULT
ConsNegotiateSSL(CONSCONN *conn)
{
    SSL *ssl;

    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return CONS_ERR_SSL_NEGOTIATE;

    if (conn->ssl_ctx == (SSL_CTX *)0) {
	Error("SSL context not initialized");
	return CONS_ERR_SSL_NEGOTIATE;
    }
    if (!(ssl = SSL_new(conn->ssl_ctx))) {
	Error("Couldn't create new SSL session");
	return CONS_ERR_SSL_NEGOTIATE;
    }
    FileSetSSL(conn->pcf, ssl);
    SSL_set_fd(ssl, FileFDNum(conn->pcf));
    CONDDEBUG((1, "About to SSL_connect() on fd %d", FileFDNum(conn->pcf)));
    if (SSL_connect(ssl) <= 0) {
	Error("SSL negotiation failed");
	ERR_print_errors_fp(stderr);
	return CONS_ERR_SSL_NEGOTIATE;
    }
    FileSetType(conn->pcf, SSLSocket);
    CONDDEBUG((1, "SSL Connection: %s :: %s", SSL_get_cipher_version(ssl),
	       SSL_get_cipher_name(ssl)));
    return CONS_OK;
}
#endif /* HAVE_OPENSSL */
