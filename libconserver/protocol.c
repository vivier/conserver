/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 */

#include <compat.h>

#include <cutil.h>
#include <libconserver.h>

char *
ConsReadReply(CONSCONN *conn, FLAG toEOF)
{
    int nr;
    static char buf[1024];

    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return (char *)0;

    BuildString((char *)0, conn->readbuf);

    while (1) {
	int l;
	switch (nr = FileRead(conn->pcf, buf, sizeof(buf))) {
	    case 0:
	    case -1:
		if (conn->readbuf->used > 1 || toEOF == FLAGTRUE)
		    break;
		Error("lost connection");
		return (char *)0;
	    default:
		while ((l = ParseIACBuf(conn->pcf, buf, &nr)) >= 0) {
		    if (l == 0)
			continue;
		    BuildStringN(buf, l, conn->readbuf);
		    nr -= l;
		    MemMove(buf, buf + l, nr);
		}
		BuildStringN(buf, nr, conn->readbuf);
		if (toEOF == FLAGTRUE)
		    continue;
		if ((conn->readbuf->used > 1) &&
		    strchr(conn->readbuf->string, '\n') != (char *)0)
		    break;
		continue;
	}
	break;
    }
    if (fDebug) {
	static STRING *tmpString = (STRING *)0;
	if (tmpString == (STRING *)0)
	    tmpString = AllocString();
	BuildString((char *)0, tmpString);
	FmtCtlStr(conn->readbuf->string, conn->readbuf->used - 1, tmpString);
	CONDDEBUG((1, "ConsReadReply: `%s'", tmpString->string));
    }
    return conn->readbuf->string;
}

CONSRESULT
ConsSendCommand(CONSCONN *conn, const char *cmd, const char *arg)
{
    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return CONS_ERR_DISCONNECTED;

    if (arg != (char *)0)
	FilePrint(conn->pcf, FLAGFALSE, "%s %s\r\n", cmd, arg);
    else
	FilePrint(conn->pcf, FLAGFALSE, "%s\r\n", cmd);

    return CONS_OK;
}

CONSRESULT
ConsLogin(CONSCONN *conn, const char *username, const char *password)
{
    char *t;

    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return CONS_ERR_DISCONNECTED;

    FilePrint(conn->pcf, FLAGFALSE, "login %s\r\n", username);

    t = ConsReadReply(conn, FLAGFALSE);
    if (t == (char *)0)
	return CONS_ERR_DISCONNECTED;

    if (strncmp(t, "passwd?", 7) == 0) {
	if (password == (char *)0) {
	    /* store the prompt so caller can display it */
	    if (conn->last_error != (char *)0)
		free(conn->last_error);
	    if (t[7] == ' ') {
		char *hostname = PruneSpace(t + 7);
		conn->last_error = StrDup(hostname);
	    } else {
		conn->last_error = (char *)0;
	    }
	    return CONS_ERR_PASSWORD;
	}
	FilePrint(conn->pcf, FLAGFALSE, "%s\r\n", password);
	t = ConsReadReply(conn, FLAGFALSE);
	if (t == (char *)0)
	    return CONS_ERR_DISCONNECTED;
	if (strcmp(t, "ok\r\n") != 0) {
	    if (conn->last_error != (char *)0)
		free(conn->last_error);
	    conn->last_error = StrDup(t);
	    return CONS_ERR_LOGIN;
	}
    } else if (strcmp(t, "ok\r\n") != 0) {
	if (conn->last_error != (char *)0)
	    free(conn->last_error);
	conn->last_error = StrDup(t);
	return CONS_ERR_LOGIN;
    }

    /* save username */
    if (conn->username != (char *)0)
	free(conn->username);
    conn->username = StrDup(username);

    return CONS_OK;
}

CONSRESULT
ConsConnectAndAuth(CONSCONN *conn, const char *host, unsigned short port,
		   const char *password)
{
    CONSRESULT rc;
    char *t;
#if HAVE_GSSAPI
    size_t toksize;
#endif

    rc = ConsConnect(conn, host, port);
    if (rc != CONS_OK)
	return rc;

    FileSetQuoteIAC(conn->pcf, FLAGTRUE);

    t = ConsReadReply(conn, FLAGFALSE);
    if (t == (char *)0 || strcmp(t, "ok\r\n") != 0) {
	if (conn->last_error != (char *)0)
	    free(conn->last_error);
	conn->last_error = StrDup(t);
	ConsDisconnect(conn);
	return CONS_ERR_PROTOCOL;
    }

#if HAVE_OPENSSL
    if (conn->sslenabled == FLAGTRUE) {
	rc = ConsSetupSSL(conn);
	if (rc != CONS_OK) {
	    ConsDisconnect(conn);
	    return rc;
	}
	FileWrite(conn->pcf, FLAGFALSE, "ssl\r\n", 5);
	t = ConsReadReply(conn, FLAGFALSE);
	if (t != (char *)0 && strcmp(t, "ok\r\n") == 0) {
	    rc = ConsNegotiateSSL(conn);
	    if (rc != CONS_OK) {
		Error("Encryption not supported by server `%s'", host);
		ConsDisconnect(conn);
		return rc;
	    }
	} else if (conn->sslrequired == FLAGTRUE) {
	    Error("Encryption not supported by server `%s'", host);
	    ConsDisconnect(conn);
	    return CONS_ERR_SSL_NEGOTIATE;
	}
    }
#endif

#if HAVE_GSSAPI
    if ((toksize = ConsCanGetGSSContext(conn, host)) > 0) {
	if (toksize > MAX_GSSAPI_TOKSIZE) {
	    Error("Maximum supported GSSAPI token size is %lu, "
		  "GSSAPI context creation reported %lu. "
		  "Server will reject authentication.",
		  (unsigned long)MAX_GSSAPI_TOKSIZE, (unsigned long)toksize);
	}
	FilePrint(conn->pcf, FLAGFALSE, "gssapi %lu\r\n",
		  (unsigned long)toksize);
	t = ConsReadReply(conn, FLAGFALSE);
	if (t != (char *)0 && strcmp(t, "ok\r\n") == 0) {
	    rc = ConsNegotiateGSSAPI(conn, toksize);
	    if (rc == CONS_OK)
		return CONS_OK;
	}
    }
#endif

    rc = ConsLogin(conn, conn->username ? conn->username : "unknown",
		   password);
    if (rc != CONS_OK) {
	if (rc != CONS_ERR_PASSWORD)
	    ConsDisconnect(conn);
	return rc;
    }

    return CONS_OK;
}

int
ConsRead(CONSCONN *conn, char *buf, int len)
{
    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return -1;
    return FileRead(conn->pcf, buf, len);
}

int
ConsWrite(CONSCONN *conn, const char *buf, int len)
{
    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return -1;
    return FileWrite(conn->pcf, FLAGFALSE, (char *)buf, len);
}
