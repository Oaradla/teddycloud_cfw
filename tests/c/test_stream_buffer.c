#include <assert.h>
#include <pthread.h>
#include <string.h>

#include "stream_buffer.h"
#include "tests.h"

#define BLOCK 4096

static void fill(uint8_t *p, size_t n, uint32_t from)
{
    for (size_t i = 0; i < n; i++)
    {
        p[i] = (uint8_t)((from + i) * 7);
    }
}

static bool_t same(const uint8_t *p, size_t n, uint32_t from)
{
    for (size_t i = 0; i < n; i++)
    {
        if (p[i] != (uint8_t)((from + i) * 7))
        {
            return FALSE;
        }
    }
    return TRUE;
}

void test_stream_buffer_header_and_ring(void)
{
    stream_buffer_t *sb = stream_buffer_create(4 * BLOCK, BLOCK, 0);
    assert(sb != NULL);
    uint8_t data[BLOCK], out[BLOCK];
    size_t got;
    bool_t active = TRUE;

    /* the header block, written in two parts */
    assert(stream_buffer_write_header(sb, 0, "abcd", 4) == NO_ERROR);
    assert(stream_buffer_write_header(sb, 4, "efgh", 4) == NO_ERROR);
    assert(stream_buffer_write_header(sb, BLOCK - 2, "xyz", 3) == ERROR_INVALID_PARAMETER);
    assert(stream_buffer_read(sb, 0, out, sizeof out, &got, 0) == NO_ERROR);
    assert(got == BLOCK && !memcmp(out, "abcdefgh", 8));
    assert(stream_buffer_read(sb, 6, out, 2, &got, 0) == NO_ERROR && got == 2 && !memcmp(out, "gh", 2));

    /* nothing behind the header yet */
    assert(stream_buffer_end(sb) == BLOCK);
    assert(stream_buffer_read(sb, BLOCK, out, sizeof out, &got, 0) == ERROR_TIMEOUT && got == 0);

    /* three blocks, read across the writes */
    for (uint32_t b = 0; b < 3; b++)
    {
        fill(data, BLOCK, BLOCK + b * BLOCK);
        assert(stream_buffer_append(sb, data, BLOCK, &active) == NO_ERROR);
    }
    assert(stream_buffer_end(sb) == 4 * BLOCK);
    assert(stream_buffer_read(sb, BLOCK + 100, out, sizeof out, &got, 0) == NO_ERROR);
    assert(got == BLOCK && same(out, got, BLOCK + 100));

    /* the reader at block 3: the writer may fill the ring up to the block kept before it */
    assert(stream_buffer_read(sb, 3 * BLOCK, out, sizeof out, &got, 0) == NO_ERROR);
    fill(data, BLOCK, 4 * BLOCK);
    assert(stream_buffer_append(sb, data, BLOCK, &active) == NO_ERROR);
    fill(data, BLOCK, 5 * BLOCK);
    assert(stream_buffer_append(sb, data, BLOCK, &active) == NO_ERROR);
    /* block 1 is overwritten, block 2 is kept */
    assert(!stream_buffer_holds(sb, BLOCK));
    assert(stream_buffer_holds(sb, 2 * BLOCK));
    assert(stream_buffer_holds(sb, 6 * BLOCK));
    assert(!stream_buffer_holds(sb, 6 * BLOCK + 1));
    assert(stream_buffer_holds(sb, 0));
    assert(stream_buffer_read(sb, BLOCK, out, sizeof out, &got, 0) == ERROR_NOT_FOUND);
    /* a read across the end of the ring stops there */
    assert(stream_buffer_read(sb, 4 * BLOCK + 10, out, sizeof out, &got, 0) == NO_ERROR);
    assert(got == BLOCK - 10 && same(out, got, 4 * BLOCK + 10));
    /* a peek copies across the end of the ring, only what is held, and leaves the reader where it is */
    assert(stream_buffer_peek(sb, 4 * BLOCK + 10, out, BLOCK));
    assert(same(out, BLOCK, 4 * BLOCK + 10));
    assert(stream_buffer_peek(sb, 2 * BLOCK, out, BLOCK) && same(out, BLOCK, 2 * BLOCK));
    assert(!stream_buffer_peek(sb, BLOCK, out, BLOCK));
    assert(!stream_buffer_peek(sb, 5 * BLOCK + 1, out, BLOCK));
    assert(!stream_buffer_peek(sb, 0, out, 4));
    assert(stream_buffer_holds(sb, 2 * BLOCK));
    assert(stream_buffer_read(sb, 5 * BLOCK, out, sizeof out, &got, 0) == NO_ERROR);
    assert(got == BLOCK && same(out, got, 5 * BLOCK));

    /* the end: the rest, then the end of the stream */
    stream_buffer_close(sb, TRUE);
    bool_t ended = FALSE;
    assert(stream_buffer_closed(sb, &ended) && ended);
    assert(stream_buffer_read(sb, 6 * BLOCK, out, sizeof out, &got, 0) == ERROR_END_OF_STREAM);
    assert(stream_buffer_append(sb, data, 1, &active) == ERROR_ABORTED);
    stream_buffer_release(sb);
}

static stream_buffer_t *shared;

static void *detach_later(void *arg)
{
    (void)arg;
    osDelayTask(200);
    stream_buffer_detach(shared);
    return NULL;
}

void test_stream_buffer_writer_stops(void)
{
    uint8_t data[BLOCK];
    fill(data, BLOCK, 0);
    bool_t active = TRUE;

    /* a full ring without a reader: the writer gives up after the idle time */
    stream_buffer_t *sb = stream_buffer_create(2 * BLOCK, BLOCK, 50);
    assert(stream_buffer_append(sb, data, BLOCK, &active) == NO_ERROR);
    assert(stream_buffer_append(sb, data, BLOCK, &active) == NO_ERROR);
    assert(stream_buffer_append(sb, data, 1, &active) == ERROR_TIMEOUT);
    stream_buffer_release(sb);

    /* a connection attached that does not read (a paused box): the writer waits on, until it detaches */
    sb = stream_buffer_create(2 * BLOCK, BLOCK, 50);
    assert(stream_buffer_append(sb, data, BLOCK, &active) == NO_ERROR);
    assert(stream_buffer_append(sb, data, BLOCK, &active) == NO_ERROR);
    stream_buffer_attach(sb);
    shared = sb;
    pthread_t thread;
    systime_t t0 = osGetSystemTime();
    assert(pthread_create(&thread, NULL, detach_later, NULL) == 0);
    assert(stream_buffer_append(sb, data, 1, &active) == ERROR_TIMEOUT);
    assert(osGetSystemTime() - t0 >= 200);
    pthread_join(thread, NULL);
    stream_buffer_release(sb);

    /* no first connection in time: the writer gives up with room left, and a connection that comes then is refused */
    sb = stream_buffer_create(4 * BLOCK, BLOCK, 0);
    stream_buffer_expect_reader(sb, 50);
    assert(stream_buffer_append(sb, data, 1, &active) == NO_ERROR);
    osDelayTask(100);
    assert(stream_buffer_append(sb, data, 1, &active) == ERROR_TIMEOUT);
    assert(!stream_buffer_attach(sb));
    stream_buffer_release(sb);

    /* with one in time it goes on, also after that one is gone */
    sb = stream_buffer_create(4 * BLOCK, BLOCK, 0);
    stream_buffer_expect_reader(sb, 50);
    assert(stream_buffer_attach(sb));
    osDelayTask(100);
    assert(stream_buffer_append(sb, data, 1, &active) == NO_ERROR);
    stream_buffer_detach(sb);
    assert(stream_buffer_append(sb, data, 1, &active) == NO_ERROR);
    stream_buffer_release(sb);

    /* the encoder stopped, or the buffer aborted */
    sb = stream_buffer_create(2 * BLOCK, BLOCK, 0);
    active = FALSE;
    assert(stream_buffer_append(sb, data, 1, &active) == ERROR_ABORTED);
    active = TRUE;
    stream_buffer_abort(sb);
    assert(stream_buffer_append(sb, data, 1, &active) == ERROR_ABORTED);
    stream_buffer_release(sb);

    assert(stream_buffer_create(BLOCK + 1, 0, 0) == NULL);
    assert(stream_buffer_create(BLOCK, BLOCK, 0) == NULL);
}

#define STREAM_BLOCKS 64

static void *writer(void *arg)
{
    (void)arg;
    uint8_t data[1000];
    bool_t active = TRUE;
    uint32_t pos = BLOCK;
    while (pos < BLOCK + STREAM_BLOCKS * BLOCK)
    {
        size_t n = sizeof data;
        if (n > BLOCK + STREAM_BLOCKS * BLOCK - pos)
        {
            n = BLOCK + STREAM_BLOCKS * BLOCK - pos;
        }
        fill(data, n, pos);
        assert(stream_buffer_append(shared, data, n, &active) == NO_ERROR);
        pos += (uint32_t)n;
    }
    stream_buffer_close(shared, TRUE);
    stream_buffer_release(shared);
    return NULL;
}

void test_stream_buffer_concurrent(void)
{
    /* a ring of 4 blocks carries a stream of 64: the writer waits for the reader */
    shared = stream_buffer_create(4 * BLOCK, BLOCK, 0);
    stream_buffer_retain(shared);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, writer, NULL) == 0);
    uint8_t out[3000];
    uint32_t pos = BLOCK;
    while (TRUE)
    {
        size_t got;
        error_t e = stream_buffer_read(shared, pos, out, sizeof out, &got, 1000);
        if (e == ERROR_END_OF_STREAM)
        {
            break;
        }
        assert(e == NO_ERROR);
        assert(same(out, got, pos));
        pos += (uint32_t)got;
    }
    assert(pos == BLOCK + STREAM_BLOCKS * BLOCK);
    pthread_join(thread, NULL);
    stream_buffer_release(shared);
}
