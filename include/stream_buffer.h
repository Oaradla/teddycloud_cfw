#pragma once

#include <stddef.h>
#include <stdint.h>
#include "error.h"
#include "os_port.h"

/*
 * A stream the encoder writes and a connection reads at the same time, kept in RAM only: the TAF
 * header block (offset 0 to 4095, written again when the encoder ends) and a ring of the latest
 * capacity bytes behind it. Offsets are those of the TAF file it stands for.
 *
 * The writer waits while the ring is full: it never overwrites the keep bytes before the position
 * read last, so a box whose connection broke can continue a little before the point the server
 * had sent. Without a connection attached and without a read for idle_ms a waiting writer gives
 * up, so an encoder whose box went away ends; a box that pauses keeps its connection attached.
 * Reference counted: the encoder, each connection and the box state each hold one.
 */
typedef struct stream_buffer_s stream_buffer_t;

/* capacity: a multiple of 4096; keep: less than capacity. NULL when out of memory. */
stream_buffer_t *stream_buffer_create(size_t capacity, size_t keep, uint32_t idle_ms);
void stream_buffer_retain(stream_buffer_t *sb);
void stream_buffer_release(stream_buffer_t *sb);

/* writes into the header block at offset (offset + length within 4096) */
error_t stream_buffer_write_header(stream_buffer_t *sb, size_t offset, const void *data, size_t length);
/* appends behind the end, waiting for room: ERROR_ABORTED when *active turns false or the buffer
   is aborted, ERROR_TIMEOUT when no connection was attached and nothing was read for idle_ms */
error_t stream_buffer_append(stream_buffer_t *sb, const void *data, size_t length, const volatile bool_t *active);
/* before the first append: a writer that sees no connection attached within wait_ms gives up with
   ERROR_TIMEOUT, whether the ring is full or not */
void stream_buffer_expect_reader(stream_buffer_t *sb, uint32_t wait_ms);
/* a connection reads from the buffer until it detaches; FALSE, and not attached, when the writer
   gave up waiting for the first one */
bool_t stream_buffer_attach(stream_buffer_t *sb);
void stream_buffer_detach(stream_buffer_t *sb);
/* the writer is done; ended: the stream ends there (its last page ends it) */
void stream_buffer_close(stream_buffer_t *sb, bool_t ended);
/* stops a writer waiting for room, and every later append */
void stream_buffer_abort(stream_buffer_t *sb);

/* reads from pos, waiting up to wait_ms for data behind the end:
   NO_ERROR with *got > 0, ERROR_TIMEOUT when nothing came, ERROR_END_OF_STREAM when the writer
   closed and pos is at the end, ERROR_NOT_FOUND when pos is no longer (or never was) in the ring */
error_t stream_buffer_read(stream_buffer_t *sb, uint32_t pos, void *data, size_t max, size_t *got, uint32_t wait_ms);
/* copies the length bytes from pos when the ring holds all of them, without moving the read position or waiting:
   for a look at what a connection already sent */
bool_t stream_buffer_peek(stream_buffer_t *sb, uint32_t pos, void *data, size_t length);
/* whether a read could start at pos: in the header, or from the oldest byte kept to the end */
bool_t stream_buffer_holds(stream_buffer_t *sb, uint32_t pos);
/* the offset behind the last byte written */
uint32_t stream_buffer_end(stream_buffer_t *sb);
bool_t stream_buffer_closed(stream_buffer_t *sb, bool_t *ended);
