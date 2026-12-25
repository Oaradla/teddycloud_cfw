#pragma once

#include "handler.h"
#include "toniefile.h"

/*
 * Streams kept in RAM only: the encoder writes into a stream buffer of the box instead of
 * <content>.stream, and the box's connection reads from it. Nothing of the audio reaches the
 * file system, for sources that forbid keeping their audio on a disk. The
 * encoder runs on when a connection breaks, so the box continues with a Range request within
 * the buffer; it stops when the box stops playing, at the next stream of the box, or when no
 * connection reads for a while. The answer carries Cache-Control: no-store, so a box with the
 * custom firmware that can play from RAM does not write it to its SD card either.
 */

/* whether the stream of this tonie is kept in RAM: always for a virtual tonie (never switched off),
   for every other stream with encode.stream_in_ram */
bool_t stream_ram_wanted(settings_t *settings, const char *ruid);
/* answers the box's content request of a stream tonie from RAM */
error_t stream_ram_serve(HttpConnection *connection, client_ctx_t *client_ctx, tonie_info_t *tonieInfo, const char *ruid);
/* starts the encoder of a stream tonie the box was just told to play, so its audio waits when the box asks for it:
   until then the box sets up its connection, which takes a CC3200 seconds. Replaces the box's stream */
void stream_ram_prepare(client_ctx_t *client_ctx, const char *ruid);
/* whether the box's stream was prepared and the box did not ask for it yet */
bool_t stream_ram_prepared(stream_ctx_t *stream_ctx);
/* drops the prepared stream of ruid (NULL: any) the box did not ask for; one it asked for goes on */
void stream_ram_cancel(stream_ctx_t *stream_ctx, const char *ruid);
/* stops the encoder of the box's RAM stream; drop: its buffer goes once no connection reads it */
void stream_ram_stop(stream_ctx_t *stream_ctx, bool_t drop);
/* copies the length bytes at pos of the box's RAM stream of ruid, when it holds them: FALSE without such a stream
   or when they are no longer (or not yet) in it */
bool_t stream_ram_peek(stream_ctx_t *stream_ctx, const char *ruid, uint32_t pos, void *data, size_t length);
/* whether the box has a RAM stream whose encoder runs */
bool_t stream_ram_running(stream_ctx_t *stream_ctx);
