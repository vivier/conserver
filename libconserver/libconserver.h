/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 */

/*
 * libconserver - client library for connecting to a conserver daemon
 */

#ifndef LIBCONSERVER_H
#define LIBCONSERVER_H

#include <compat.h>
#include <cutil.h>

#if HAVE_OPENSSL
# include <openssl/ssl.h>
#endif

#if HAVE_GSSAPI
# include <gssapi/gssapi.h>
# define MAX_GSSAPI_TOKSIZE (64*1024)
#endif

typedef enum consResult {
    CONS_OK = 0,
    CONS_ERR_CONNECT,
    CONS_ERR_SSL_INIT,
    CONS_ERR_SSL_NEGOTIATE,
    CONS_ERR_GSSAPI,
    CONS_ERR_LOGIN,
    CONS_ERR_PASSWORD,
    CONS_ERR_PROTOCOL,
    CONS_ERR_REDIRECT,
    CONS_ERR_DISCONNECTED,
    CONS_ERR_NOMEM
} CONSRESULT;

typedef struct consConn {
    CONSFILE *pcf;

    char *username;

#if HAVE_OPENSSL
    SSL_CTX *ssl_ctx;
    char *sslcredentials;
    char *sslcacertificatefile;
    char *sslcacertificatepath;
    FLAG sslenabled;
    FLAG sslrequired;
#endif

#if HAVE_GSSAPI
    gss_name_t gss_server_name;
    gss_ctx_id_t gss_secctx;
    gss_buffer_desc gss_mytok;
#endif

    int attn;
    int esc;
    unsigned int sversion;
    FLAG striphigh;

    unsigned short replay;
    unsigned short playback;
#if defined(TIOCGWINSZ)
    unsigned short ws_row;
#endif

    STRING *readbuf;

    char *last_reply;
    char *last_error;

    char *redirect;
} CONSCONN;

/* lifecycle */
CONSCONN *ConsConnCreate(void);
void ConsConnDestroy(CONSCONN **);

/* connection */
CONSRESULT ConsConnect(CONSCONN *conn, const char *host, unsigned short port);
void ConsDisconnect(CONSCONN *conn);
int ConsGetFD(CONSCONN *conn);
FLAG ConsIsSSL(CONSCONN *conn);

/* security */
#if HAVE_OPENSSL
CONSRESULT ConsSetupSSL(CONSCONN *conn);
CONSRESULT ConsNegotiateSSL(CONSCONN *conn);
#endif

#if HAVE_GSSAPI
size_t ConsCanGetGSSContext(CONSCONN *conn, const char *servername);
CONSRESULT ConsNegotiateGSSAPI(CONSCONN *conn, size_t toksize);
#endif

/* authentication */
CONSRESULT ConsLogin(CONSCONN *conn, const char *username,
		     const char *password);

/* protocol operations */
char *ConsReadReply(CONSCONN *conn, FLAG toEOF);
CONSRESULT ConsSendCommand(CONSCONN *conn, const char *cmd, const char *arg);

/* high-level command: connect + SSL + GSSAPI + login, follows redirects */
CONSRESULT ConsConnectAndAuth(CONSCONN *conn, const char *host,
			      unsigned short port, const char *password);

/* session setup (protocol portion of CallUp) */
typedef struct consSessionInfo {
    char *state;	/* "attached", "spy", "read-only", "down" */
    char *motd;
    unsigned int sversion;
} CONSSESSIONINFO;

CONSRESULT ConsSessionSetup(CONSCONN *conn, CONSSESSIONINFO *info);
void ConsSessionInfoFree(CONSSESSIONINFO *info);

/* raw I/O for interactive sessions */
int ConsRead(CONSCONN *conn, char *buf, int len);
int ConsWrite(CONSCONN *conn, const char *buf, int len);

#endif /* LIBCONSERVER_H */
