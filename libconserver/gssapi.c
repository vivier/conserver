/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 */

#include <compat.h>

#include <cutil.h>
#include <libconserver.h>

#if HAVE_GSSAPI

size_t
ConsCanGetGSSContext(CONSCONN *conn, const char *servername)
{
    char namestr[128];
    gss_buffer_desc namebuf;
    OM_uint32 stmaj, stmin;
    const char *hostname = servername;
    struct hostent *hp;
    struct in_addr addr;

    if (conn == (CONSCONN *)0)
	return 0;

    if (inet_aton(servername, &addr)) {
	hp = gethostbyaddr((char *)&addr, sizeof(addr), AF_INET);
	if (hp != (struct hostent *)0 && hp->h_name != (char *)0)
	    hostname = hp->h_name;
    }

    snprintf(namestr, sizeof(namestr), "host@%s", hostname);
    namebuf.value = namestr;
    namebuf.length = strlen(namestr) + 1;
    stmaj =
	gss_import_name(&stmin, &namebuf, GSS_C_NT_HOSTBASED_SERVICE,
			&conn->gss_server_name);
    if (stmaj != GSS_S_COMPLETE) {
	Error("gss_import_name failed");
	return 0;
    }
    conn->gss_secctx = GSS_C_NO_CONTEXT;
    conn->gss_mytok.length = 0;
    conn->gss_mytok.value = NULL;

    stmaj =
	gss_init_sec_context(&stmin, GSS_C_NO_CREDENTIAL, &conn->gss_secctx,
			     conn->gss_server_name, GSS_C_NULL_OID,
			     GSS_C_MUTUAL_FLAG, 0,
			     GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
			     &conn->gss_mytok, NULL, NULL);

    if (stmaj != GSS_S_COMPLETE && stmaj != GSS_S_CONTINUE_NEEDED) {
	gss_release_name(&stmin, &conn->gss_server_name);
	return 0;
    }
    return conn->gss_mytok.length;
}

CONSRESULT
ConsNegotiateGSSAPI(CONSCONN *conn, size_t toksize)
{
    OM_uint32 stmaj, stmin;
    gss_buffer_desc servertok;
    char *buf = NULL;
    int nr;

    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return CONS_ERR_GSSAPI;

    buf = malloc(toksize);
    if (buf == NULL)
	return CONS_ERR_NOMEM;

    FileSetQuoteIAC(conn->pcf, FLAGFALSE);
    FileWrite(conn->pcf, FLAGFALSE, conn->gss_mytok.value,
	      conn->gss_mytok.length);
    FileSetQuoteIAC(conn->pcf, FLAGTRUE);
    nr = FileRead(conn->pcf, buf, toksize);
    if (nr <= 0) {
	free(buf);
	return CONS_ERR_GSSAPI;
    }
    servertok.length = nr;
    servertok.value = buf;

    stmaj =
	gss_init_sec_context(&stmin, GSS_C_NO_CREDENTIAL, &conn->gss_secctx,
			     conn->gss_server_name, GSS_C_NULL_OID,
			     GSS_C_MUTUAL_FLAG, 0,
			     GSS_C_NO_CHANNEL_BINDINGS, &servertok, NULL,
			     &conn->gss_mytok, NULL, NULL);
    gss_release_buffer(&stmin, &conn->gss_mytok);
    gss_release_name(&stmin, &conn->gss_server_name);
    free(buf);

    if (stmaj != GSS_S_COMPLETE)
	return CONS_ERR_GSSAPI;

    return CONS_OK;
}
#endif /* HAVE_GSSAPI */
