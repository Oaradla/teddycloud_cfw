#include <string.h>

#include "stream_buffer.h"

#define STREAM_BUFFER_HEADER 4096
#define STREAM_BUFFER_POLL_MS 10

struct stream_buffer_s
{
    OsMutex mutex;
    uint32_t refs;
    uint8_t header[STREAM_BUFFER_HEADER];
    uint8_t *ring;
    size_t capacity;
    size_t keep;
    uint32_t idle_ms;
    uint32_t end;        /* behind the last byte written, from STREAM_BUFFER_HEADER on */
    uint32_t read_pos;   /* the position read last */
    systime_t read_time; /* when it was read, or the last connection went */
    uint32_t expect_ms;  /* how long the writer goes on without a first connection, 0: no limit */
    systime_t expect_time;
    uint32_t readers;    /* connections attached: while one is, the writer waits without a limit */
    bool_t closed;
    bool_t ended;
    bool_t aborted;
    bool_t expired; /* the first connection did not come in time */
};

/* the oldest offset the ring still holds */
static uint32_t oldest(const stream_buffer_t *sb)
{
    uint32_t written = sb->end - STREAM_BUFFER_HEADER;
    return written > sb->capacity ? sb->end - (uint32_t)sb->capacity : STREAM_BUFFER_HEADER;
}

stream_buffer_t *stream_buffer_create(size_t capacity, size_t keep, uint32_t idle_ms)
{
    if (capacity == 0 || capacity % STREAM_BUFFER_HEADER || keep >= capacity)
    {
        return NULL;
    }
    stream_buffer_t *sb = osAllocMem(sizeof(stream_buffer_t));
    if (sb == NULL)
    {
        return NULL;
    }
    memset(sb, 0, sizeof(*sb));
    sb->ring = osAllocMem(capacity);
    if (sb->ring == NULL || !osCreateMutex(&sb->mutex))
    {
        osFreeMem(sb->ring);
        osFreeMem(sb);
        return NULL;
    }
    sb->refs = 1;
    sb->capacity = capacity;
    sb->keep = keep;
    sb->idle_ms = idle_ms;
    sb->end = STREAM_BUFFER_HEADER;
    sb->read_pos = STREAM_BUFFER_HEADER;
    sb->read_time = osGetSystemTime();
    return sb;
}

void stream_buffer_retain(stream_buffer_t *sb)
{
    osAcquireMutex(&sb->mutex);
    sb->refs++;
    osReleaseMutex(&sb->mutex);
}

void stream_buffer_release(stream_buffer_t *sb)
{
    if (sb == NULL)
    {
        return;
    }
    osAcquireMutex(&sb->mutex);
    bool_t last = --sb->refs == 0;
    osReleaseMutex(&sb->mutex);
    if (last)
    {
        osDeleteMutex(&sb->mutex);
        /* the audio is gone from memory as well, not only unreachable */
        memset(sb->ring, 0, sb->capacity);
        osFreeMem(sb->ring);
        osFreeMem(sb);
    }
}

error_t stream_buffer_write_header(stream_buffer_t *sb, size_t offset, const void *data, size_t length)
{
    if (offset > STREAM_BUFFER_HEADER || length > STREAM_BUFFER_HEADER - offset)
    {
        return ERROR_INVALID_PARAMETER;
    }
    osAcquireMutex(&sb->mutex);
    memcpy(&sb->header[offset], data, length);
    osReleaseMutex(&sb->mutex);
    return NO_ERROR;
}

error_t stream_buffer_append(stream_buffer_t *sb, const void *data, size_t length, const volatile bool_t *active)
{
    const uint8_t *p = data;
    while (length > 0)
    {
        osAcquireMutex(&sb->mutex);
        if (sb->aborted || sb->closed || (active != NULL && !*active))
        {
            osReleaseMutex(&sb->mutex);
            return ERROR_ABORTED;
        }
        if (sb->expect_ms != 0 && osGetSystemTime() - sb->expect_time > sb->expect_ms)
        {
            sb->expired = TRUE;
            osReleaseMutex(&sb->mutex);
            return ERROR_TIMEOUT;
        }
        /* room up to the bytes kept before the position read last */
        uint32_t keep_from = sb->read_pos > STREAM_BUFFER_HEADER + sb->keep ? sb->read_pos - (uint32_t)sb->keep : STREAM_BUFFER_HEADER;
        if (keep_from < oldest(sb))
        {
            keep_from = oldest(sb);
        }
        size_t room = sb->capacity - (sb->end - keep_from);
        if (room == 0)
        {
            bool_t idle = sb->idle_ms != 0 && sb->readers == 0 && osGetSystemTime() - sb->read_time > sb->idle_ms;
            osReleaseMutex(&sb->mutex);
            if (idle)
            {
                return ERROR_TIMEOUT;
            }
            osDelayTask(STREAM_BUFFER_POLL_MS);
            continue;
        }
        size_t index = (sb->end - STREAM_BUFFER_HEADER) % sb->capacity;
        size_t n = length;
        if (n > room)
        {
            n = room;
        }
        if (n > sb->capacity - index)
        {
            n = sb->capacity - index;
        }
        memcpy(&sb->ring[index], p, n);
        sb->end += (uint32_t)n;
        osReleaseMutex(&sb->mutex);
        p += n;
        length -= n;
    }
    return NO_ERROR;
}

void stream_buffer_expect_reader(stream_buffer_t *sb, uint32_t wait_ms)
{
    osAcquireMutex(&sb->mutex);
    sb->expect_ms = wait_ms;
    sb->expect_time = osGetSystemTime();
    osReleaseMutex(&sb->mutex);
}

bool_t stream_buffer_attach(stream_buffer_t *sb)
{
    osAcquireMutex(&sb->mutex);
    bool_t attached = !sb->expired;
    if (attached)
    {
        sb->readers++;
        sb->expect_ms = 0;
    }
    osReleaseMutex(&sb->mutex);
    return attached;
}

void stream_buffer_detach(stream_buffer_t *sb)
{
    osAcquireMutex(&sb->mutex);
    sb->readers--;
    sb->read_time = osGetSystemTime();
    osReleaseMutex(&sb->mutex);
}

void stream_buffer_close(stream_buffer_t *sb, bool_t ended)
{
    osAcquireMutex(&sb->mutex);
    sb->closed = TRUE;
    sb->ended = ended;
    osReleaseMutex(&sb->mutex);
}

void stream_buffer_abort(stream_buffer_t *sb)
{
    osAcquireMutex(&sb->mutex);
    sb->aborted = TRUE;
    osReleaseMutex(&sb->mutex);
}

bool_t stream_buffer_peek(stream_buffer_t *sb, uint32_t pos, void *data, size_t length)
{
    osAcquireMutex(&sb->mutex);
    bool_t held = pos >= STREAM_BUFFER_HEADER && pos >= oldest(sb) && pos <= sb->end && length <= sb->end - pos;
    if (held)
    {
        size_t index = (pos - STREAM_BUFFER_HEADER) % sb->capacity;
        size_t first = length < sb->capacity - index ? length : sb->capacity - index;
        memcpy(data, &sb->ring[index], first);
        memcpy((uint8_t *)data + first, sb->ring, length - first);
    }
    osReleaseMutex(&sb->mutex);
    return held;
}

error_t stream_buffer_read(stream_buffer_t *sb, uint32_t pos, void *data, size_t max, size_t *got, uint32_t wait_ms)
{
    systime_t start = osGetSystemTime();
    *got = 0;
    while (TRUE)
    {
        osAcquireMutex(&sb->mutex);
        sb->read_time = osGetSystemTime();
        if (pos < STREAM_BUFFER_HEADER)
        {
            size_t n = STREAM_BUFFER_HEADER - pos;
            if (n > max)
            {
                n = max;
            }
            memcpy(data, &sb->header[pos], n);
            sb->read_pos = STREAM_BUFFER_HEADER;
            osReleaseMutex(&sb->mutex);
            *got = n;
            return NO_ERROR;
        }
        if (pos < oldest(sb) || pos > sb->end)
        {
            osReleaseMutex(&sb->mutex);
            return ERROR_NOT_FOUND;
        }
        sb->read_pos = pos;
        if (pos < sb->end)
        {
            size_t index = (pos - STREAM_BUFFER_HEADER) % sb->capacity;
            size_t n = sb->end - pos;
            if (n > max)
            {
                n = max;
            }
            if (n > sb->capacity - index)
            {
                n = sb->capacity - index;
            }
            memcpy(data, &sb->ring[index], n);
            osReleaseMutex(&sb->mutex);
            *got = n;
            return NO_ERROR;
        }
        bool_t closed = sb->closed;
        osReleaseMutex(&sb->mutex);
        if (closed)
        {
            return ERROR_END_OF_STREAM;
        }
        if (osGetSystemTime() - start >= wait_ms)
        {
            return ERROR_TIMEOUT;
        }
        osDelayTask(STREAM_BUFFER_POLL_MS);
    }
}

bool_t stream_buffer_holds(stream_buffer_t *sb, uint32_t pos)
{
    osAcquireMutex(&sb->mutex);
    bool_t holds = pos < STREAM_BUFFER_HEADER || (pos >= oldest(sb) && pos <= sb->end);
    osReleaseMutex(&sb->mutex);
    return holds;
}

uint32_t stream_buffer_end(stream_buffer_t *sb)
{
    osAcquireMutex(&sb->mutex);
    uint32_t end = sb->end;
    osReleaseMutex(&sb->mutex);
    return end;
}

bool_t stream_buffer_closed(stream_buffer_t *sb, bool_t *ended)
{
    osAcquireMutex(&sb->mutex);
    bool_t closed = sb->closed;
    if (ended != NULL)
    {
        *ended = sb->ended;
    }
    osReleaseMutex(&sb->mutex);
    return closed;
}
