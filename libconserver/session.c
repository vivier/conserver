/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 */

#include <compat.h>

#include <cutil.h>
#include <libconserver.h>

void
ConsSessionInfoFree(CONSSESSIONINFO *info)
{
    if (info == (CONSSESSIONINFO *)0)
	return;
    if (info->state != (char *)0) {
	free(info->state);
	info->state = (char *)0;
    }
    if (info->motd != (char *)0) {
	free(info->motd);
	info->motd = (char *)0;
    }
}

CONSRESULT
ConsSessionSetup(CONSCONN *conn, CONSSESSIONINFO *info)
{
    char *r;
    int attn, esc;

    if (conn == (CONSCONN *)0 || conn->pcf == (CONSFILE *)0)
	return CONS_ERR_DISCONNECTED;

    if (info != (CONSSESSIONINFO *)0) {
	info->state = (char *)0;
	info->motd = (char *)0;
	info->sversion = 0;
    }

    attn = conn->attn;
    esc = conn->esc;

    if (attn == -1 || esc == -1) {
	attn = DEFATTN;
	esc = DEFESC;
    } else {
	FilePrint(conn->pcf, FLAGFALSE, "%c%ce%c%c", DEFATTN, DEFESC,
		  attn, esc);
	r = ConsReadReply(conn, FLAGFALSE);
	if (r == (char *)0)
	    return CONS_ERR_DISCONNECTED;
	if (strncmp(r, "[redef:", 7) != 0) {
	    Error("protocol botch on redef of escape sequence");
	    return CONS_ERR_PROTOCOL;
	}
    }
    conn->attn = attn;
    conn->esc = esc;

    /* query console state */
    FilePrint(conn->pcf, FLAGFALSE, "%c%c=", attn, esc);
    r = ConsReadReply(conn, FLAGFALSE);
    if (r == (char *)0)
	return CONS_ERR_DISCONNECTED;
    if (info != (CONSSESSIONINFO *)0) {
	if (strncmp(r, "[unknown", 8) != 0 && strncmp(r, "[up]", 4) != 0) {
	    info->state = StrDup(r);
	} else {
	    info->state = StrDup(r);
	}
    }

    /* query server version */
    FilePrint(conn->pcf, FLAGFALSE, "%c%c%c", attn, esc, 0xD6);
    r = ConsReadReply(conn, FLAGFALSE);
    if (r == (char *)0)
	return CONS_ERR_DISCONNECTED;
    if (strncmp(r, "[unknown", 8) != 0)
	conn->sversion = AtoU(r + 1);
    if (info != (CONSSESSIONINFO *)0)
	info->sversion = conn->sversion;

    /* retrieve MOTD */
    FilePrint(conn->pcf, FLAGFALSE, "%c%cm", attn, esc);
    r = ConsReadReply(conn, FLAGFALSE);
    if (r == (char *)0)
	return CONS_ERR_DISCONNECTED;
    if (info != (CONSSESSIONINFO *)0) {
	if (strncmp(r, "[unknown", 8) != 0 &&
	    strncmp(r, "[-- MOTD --]", 12) != 0) {
	    info->motd = StrDup(r);
	}
    }

    /* playback and replay */
    if (conn->sversion >= 8001014) {
	if (conn->playback) {
	    unsigned short lines = conn->playback;
#if defined(TIOCGWINSZ)
	    if (lines == 1 && conn->ws_row > 0)
		lines = conn->ws_row;
	    else if (lines > 1)
		lines = lines - 1;
#endif
	    FilePrint(conn->pcf, FLAGFALSE, "%c%cP%hu\r", attn, esc, lines);
	    r = ConsReadReply(conn, FLAGFALSE);
	    if (r == (char *)0)
		return CONS_ERR_DISCONNECTED;
	}

	if (conn->replay) {
	    unsigned short lines = conn->replay;
#if defined(TIOCGWINSZ)
	    if (lines == 1 && conn->ws_row > 0)
		lines = conn->ws_row;
	    else if (lines > 1)
		lines = lines - 1;
#endif
	    FilePrint(conn->pcf, FLAGFALSE, "%c%cR%hu\r", attn, esc, lines);
	    r = ConsReadReply(conn, FLAGFALSE);
	    if (r == (char *)0)
		return CONS_ERR_DISCONNECTED;
	}
    }

    /* query connected consoles */
    FilePrint(conn->pcf, FLAGFALSE, "%c%c;", attn, esc);
    r = ConsReadReply(conn, FLAGFALSE);
    if (r == (char *)0)
	return CONS_ERR_DISCONNECTED;

    return CONS_OK;
}
