/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 */

#include <compat.h>

#include <cutil.h>
#include <libconserver.h>
#if USE_IPV6
# include <sys/socket.h>
# include <netdb.h>
#endif

CONSCONN *
ConsConnCreate(void)
{
    CONSCONN *conn;

    if ((conn = (CONSCONN *)calloc(1, sizeof(CONSCONN))) == (CONSCONN *)0)
	return (CONSCONN *)0;

    conn->pcf = (CONSFILE *)0;
    conn->username = (char *)0;

#if HAVE_OPENSSL
    conn->ssl_ctx = (SSL_CTX *)0;
    conn->sslcredentials = (char *)0;
    conn->sslcacertificatefile = (char *)0;
    conn->sslcacertificatepath = (char *)0;
    conn->sslenabled = FLAGFALSE;
    conn->sslrequired = FLAGFALSE;
#endif

#if HAVE_GSSAPI
    conn->gss_server_name = GSS_C_NO_NAME;
    conn->gss_secctx = GSS_C_NO_CONTEXT;
    conn->gss_mytok.length = 0;
    conn->gss_mytok.value = NULL;
#endif

    conn->attn = -1;
    conn->esc = -1;
    conn->sversion = 0;
    conn->striphigh = FLAGFALSE;

    conn->replay = 0;
    conn->playback = 0;
#if defined(TIOCGWINSZ)
    conn->ws_row = 0;
#endif

    conn->readbuf = AllocString();
    conn->last_reply = (char *)0;
    conn->last_error = (char *)0;
    conn->redirect = (char *)0;

    return conn;
}

void
ConsConnDestroy(CONSCONN **pconn)
{
    CONSCONN *conn;

    if (pconn == (CONSCONN **)0 || *pconn == (CONSCONN *)0)
	return;

    conn = *pconn;

    ConsDisconnect(conn);

#if HAVE_OPENSSL
    if (conn->ssl_ctx != (SSL_CTX *)0) {
	SSL_CTX_free(conn->ssl_ctx);
	conn->ssl_ctx = (SSL_CTX *)0;
    }
    if (conn->sslcredentials != (char *)0)
	free(conn->sslcredentials);
    if (conn->sslcacertificatefile != (char *)0)
	free(conn->sslcacertificatefile);
    if (conn->sslcacertificatepath != (char *)0)
	free(conn->sslcacertificatepath);
#endif

    if (conn->username != (char *)0)
	free(conn->username);
    if (conn->readbuf != (STRING *)0)
	DestroyString(conn->readbuf);
    if (conn->last_reply != (char *)0)
	free(conn->last_reply);
    if (conn->last_error != (char *)0)
	free(conn->last_error);
    if (conn->redirect != (char *)0)
	free(conn->redirect);

    free(conn);
    *pconn = (CONSCONN *)0;
}

void
ConsDisconnect(CONSCONN *conn)
{
    if (conn == (CONSCONN *)0)
	return;
    if (conn->pcf != (CONSFILE *)0) {
	FileClose(&conn->pcf);
    }
}

CONSRESULT
ConsConnect(CONSCONN *conn, const char *pcToHost, unsigned short sPort)
{
    int s;
#if USE_IPV6
    int error;
    char host[NI_MAXHOST];
    char serv[NI_MAXSERV];
    struct addrinfo *ai, *rp, hints;
#elif USE_UNIX_DOMAIN_SOCKETS
    struct sockaddr_un port;
    static STRING *portPath = (STRING *)0;
#else
    struct hostent *hp = (struct hostent *)0;
    struct sockaddr_in port;
#endif
#if HAVE_SETSOCKOPT
    int one = 1;
#endif

    if (conn == (CONSCONN *)0)
	return CONS_ERR_CONNECT;

    /* close any existing connection */
    ConsDisconnect(conn);

#if USE_IPV6
# if HAVE_MEMSET
    memset(&hints, 0, sizeof(hints));
# else
    bzero(&hints, sizeof(hints));
# endif
#else
# if HAVE_MEMSET
    memset((void *)(&port), '\000', sizeof(port));
# else
    bzero((char *)(&port), sizeof(port));
# endif
#endif

#if USE_IPV6
    hints.ai_flags = AI_ADDRCONFIG;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(serv, sizeof(serv), "%hu", sPort);

    error = getaddrinfo(pcToHost, serv, &hints, &ai);
    if (error) {
	Error("getaddrinfo(%s): %s", pcToHost, gai_strerror(error));
	return CONS_ERR_CONNECT;
    }

    rp = ai;
    while (rp) {
	error =
	    getnameinfo(rp->ai_addr, rp->ai_addrlen, host, sizeof(host),
			serv, sizeof(serv),
			NI_NUMERICHOST | NI_NUMERICSERV);
	if (error) {
	    rp = rp->ai_next;
	    continue;
	}
	CONDDEBUG((1, "ConsConnect: hostname=%s, ip=%s, port=%s", pcToHost,
		   host, serv));

	s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
	if (s != -1) {
# if HAVE_SETSOCKOPT
	    if (setsockopt
		(s, SOL_SOCKET, SO_KEEPALIVE, (char *)&one,
		 sizeof(one)) < 0)
		goto fail;
# endif
	    if (connect(s, rp->ai_addr, rp->ai_addrlen) == 0)
		goto success;
	  fail:
	    close(s);
	}
	rp = rp->ai_next;
    }
    Error("Unable to connect to %s:%s", host, serv);
    freeaddrinfo(ai);
    return CONS_ERR_CONNECT;
  success:
    freeaddrinfo(ai);
#elif USE_UNIX_DOMAIN_SOCKETS
    if (portPath == (STRING *)0)
	portPath = AllocString();
    BuildStringPrint(portPath, "%s/%hu", pcToHost, sPort);
    port.sun_family = AF_UNIX;
    if (portPath->used > sizeof(port.sun_path)) {
	Error("ConsConnect: path to socket too long: %s", portPath->string);
	return CONS_ERR_CONNECT;
    }
    StrCpy(port.sun_path, portPath->string, sizeof(port.sun_path));

    CONDDEBUG((1, "ConsConnect: socket=%s", port.sun_path));

    if ((s = socket(AF_UNIX, SOCK_STREAM, 0)) < 0) {
	Error("socket(AF_UNIX,SOCK_STREAM): %s", strerror(errno));
	return CONS_ERR_CONNECT;
    }

    if (connect(s, (struct sockaddr *)(&port), sizeof(port)) < 0) {
	Error("connect(): %s: %s", port.sun_path, strerror(errno));
	close(s);
	return CONS_ERR_CONNECT;
    }
#else
# if HAVE_INET_ATON
    if (inet_aton(pcToHost, &(port.sin_addr)) == 0)
# else
    port.sin_addr.s_addr = inet_addr(pcToHost);
    if ((in_addr_t) (-1) == port.sin_addr.s_addr)
# endif
    {
	if ((struct hostent *)0 != (hp = gethostbyname(pcToHost))) {
# if HAVE_MEMCPY
	    memcpy((char *)&port.sin_addr.s_addr, (char *)hp->h_addr,
		   hp->h_length);
# else
	    bcopy((char *)hp->h_addr, (char *)&port.sin_addr.s_addr,
		  hp->h_length);
# endif
	} else {
	    Error("gethostbyname(%s): %s", pcToHost, hstrerror(h_errno));
	    return CONS_ERR_CONNECT;
	}
    }
    port.sin_port = htons(sPort);
    port.sin_family = AF_INET;

    if (fDebug) {
	if ((struct hostent *)0 != hp && (char *)0 != hp->h_name) {
	    CONDDEBUG((1, "ConsConnect: hostname=%s (%s), ip=%s, port=%hu",
		       hp->h_name, pcToHost, inet_ntoa(port.sin_addr),
		       sPort));
	} else {
	    CONDDEBUG((1,
		       "ConsConnect: hostname=<unresolved> (%s), ip=%s, port=%hu",
		       pcToHost, inet_ntoa(port.sin_addr), sPort));
	}
    }

    if ((s = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
	Error("socket(AF_INET,SOCK_STREAM): %s", strerror(errno));
	return CONS_ERR_CONNECT;
    }
# if HAVE_SETSOCKOPT
    if (setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char *)&one, sizeof(one))
	< 0) {
	Error("setsockopt(SO_KEEPALIVE): %s", strerror(errno));
	close(s);
	return CONS_ERR_CONNECT;
    }
# endif

    if (connect(s, (struct sockaddr *)(&port), sizeof(port)) < 0) {
	Error("connect(): %hu@%s: %s", ntohs(port.sin_port), pcToHost,
	      strerror(errno));
	close(s);
	return CONS_ERR_CONNECT;
    }
#endif

    conn->pcf = FileOpenFD(s, simpleSocket);
    if (conn->pcf == (CONSFILE *)0) {
	close(s);
	return CONS_ERR_CONNECT;
    }
    return CONS_OK;
}

int
ConsGetFD(CONSCONN *conn)
{
    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return -1;
    return FileFDNum(conn->pcf);
}

FLAG
ConsIsSSL(CONSCONN *conn)
{
#if HAVE_OPENSSL
    if (conn != (CONSCONN *)0 && conn->pcf != (CONSFILE *)0 &&
	FileGetType(conn->pcf) == SSLSocket)
	return FLAGTRUE;
#endif
    return FLAGFALSE;
}
