#include <string.h>

#include "stream_ram.h"
#include "cfw.h"
#include "debug.h"
#include "error_text.h"
#include "mutex_manager.h"
#include "os_port.h"
#include "settings.h"

/* a box whose connection broke asks again within seconds; without a connection that long the encoder stops */
#define STREAM_RAM_IDLE_MS (5 * 60 * 1000)
/* a stream prepared for a play command the box never asks for, such as when it went offline: the encoder stops
   and lets go of the source; a box asks within about 10 s */
#define STREAM_RAM_UNSERVED_MS (30 * 1000)
/* kept before the position sent last, for the bytes a broken connection lost on the way */
#define STREAM_RAM_KEEP (512 * 1024)
/* how long a connection waits for the encoder before it checks again */
#define STREAM_RAM_WAIT_MS 1000

struct stream_ram_s
{
    stream_buffer_t *buffer;
    char ruid[17];
    char *source;
    size_t skip_seconds;
    bool_t sweep;
    bool_t active; /* the encoder runs while it is true */
    bool_t quit;   /* the encoder ended */
    bool_t served; /* the box asked for it; FALSE while it was only prepared for a play command */
    error_t error;
    uint32_t refs; /* the box state and the encoder task, under MUTEX_STREAM_RAM */
    OsTaskParameters taskParams;
};

static void stream_ram_unref(stream_ram_t *ram)
{
    mutex_lock(MUTEX_STREAM_RAM);
    bool_t last = --ram->refs == 0;
    mutex_unlock(MUTEX_STREAM_RAM);
    if (last)
    {
        stream_buffer_release(ram->buffer);
        osFreeMem(ram->source);
        osFreeMem(ram);
    }
}

static void stream_ram_task(void *param)
{
    stream_ram_t *ram = param;
    ram->error = ffmpeg_stream_to_buffer(ram->source, ram->skip_seconds, ram->buffer, &ram->active, &ram->sweep);
    TRACE_INFO("RAM stream of %s ended: %s\r\n", ram->ruid, error2text(ram->error));
    ram->quit = TRUE;
    stream_ram_unref(ram);
    osDeleteTask(OS_SELF_TASK_ID);
}

bool_t stream_ram_wanted(settings_t *settings, const char *ruid)
{
    /* a part of the CFW: without it, every stream goes into its file as before */
    if (!cfw_enabled(settings))
    {
        return FALSE;
    }
    /* the virtual tonies of the remote control always, whatever the setting: no setting may put their
       audio into a file; encode.stream_in_ram only adds the streams of all other tonies */
    if (cfw_is_virtual_ruid(ruid))
    {
        return TRUE;
    }
    return settings->encode.stream_in_ram;
}

void stream_ram_stop(stream_ctx_t *stream_ctx, bool_t drop)
{
    mutex_lock(MUTEX_STREAM_RAM);
    stream_ram_t *ram = stream_ctx->ram;
    if (drop)
    {
        stream_ctx->ram = NULL;
    }
    if (ram != NULL && !drop)
    {
        ram->refs++; /* kept until the stop below */
    }
    mutex_unlock(MUTEX_STREAM_RAM);
    if (ram == NULL)
    {
        return;
    }
    if (!ram->quit)
    {
        TRACE_INFO("Stopping the RAM stream of %s\r\n", ram->ruid);
    }
    ram->active = FALSE;
    stream_buffer_abort(ram->buffer);
    stream_ram_unref(ram);
}

bool_t stream_ram_peek(stream_ctx_t *stream_ctx, const char *ruid, uint32_t pos, void *data, size_t length)
{
    stream_buffer_t *buffer = NULL;
    mutex_lock(MUTEX_STREAM_RAM);
    if (stream_ctx->ram != NULL && !osStrcasecmp(stream_ctx->ram->ruid, ruid))
    {
        buffer = stream_ctx->ram->buffer;
        stream_buffer_retain(buffer);
    }
    mutex_unlock(MUTEX_STREAM_RAM);
    if (buffer == NULL)
    {
        return FALSE;
    }
    bool_t held = stream_buffer_peek(buffer, pos, data, length);
    stream_buffer_release(buffer);
    return held;
}

bool_t stream_ram_running(stream_ctx_t *stream_ctx)
{
    mutex_lock(MUTEX_STREAM_RAM);
    bool_t running = stream_ctx->ram != NULL && !stream_ctx->ram->quit;
    mutex_unlock(MUTEX_STREAM_RAM);
    return running;
}

/* whether the box's stream was prepared and not asked for yet; ruid NULL: any */
static bool_t stream_ram_waits(stream_ctx_t *stream_ctx, const char *ruid)
{
    mutex_lock(MUTEX_STREAM_RAM);
    stream_ram_t *ram = stream_ctx->ram;
    bool_t waits = ram != NULL && !ram->served && (ruid == NULL || !osStrcasecmp(ram->ruid, ruid));
    mutex_unlock(MUTEX_STREAM_RAM);
    return waits;
}

bool_t stream_ram_prepared(stream_ctx_t *stream_ctx)
{
    return stream_ram_waits(stream_ctx, NULL);
}

void stream_ram_cancel(stream_ctx_t *stream_ctx, const char *ruid)
{
    if (stream_ram_waits(stream_ctx, ruid))
    {
        stream_ram_stop(stream_ctx, TRUE);
    }
}

/* a new RAM stream of the box, which replaces the one it had; served: for a request, not only prepared for a play
   command. NULL when out of memory */
static stream_ram_t *stream_ram_start(client_ctx_t *client_ctx, tonie_info_t *tonieInfo, const char *ruid, bool_t sweep, bool_t served)
{
    settings_t *settings = client_ctx->settings;
    stream_ctx_t *stream_ctx = &client_ctx->state->box.stream_ctx;
    size_t capacity = settings->encode.stream_ram_size & ~(size_t)(TONIEFILE_FRAME_SIZE - 1);
    size_t keep = capacity / 4 < STREAM_RAM_KEEP ? capacity / 4 : STREAM_RAM_KEEP;

    stream_ram_t *ram = osAllocMem(sizeof(stream_ram_t));
    if (ram == NULL)
    {
        return NULL;
    }
    osMemset(ram, 0, sizeof(*ram));
    ram->buffer = stream_buffer_create(capacity, keep, STREAM_RAM_IDLE_MS);
    ram->source = strdup(tonieInfo->json._source_resolved);
    if (ram->buffer == NULL || ram->source == NULL)
    {
        stream_buffer_release(ram->buffer);
        osFreeMem(ram->source);
        osFreeMem(ram);
        return NULL;
    }
    osStrncpy(ram->ruid, ruid, sizeof(ram->ruid) - 1);
    ram->skip_seconds = tonieInfo->json.skip_seconds;
    ram->sweep = sweep;
    ram->served = served;
    if (!served)
    {
        stream_buffer_expect_reader(ram->buffer, STREAM_RAM_UNSERVED_MS);
    }
    ram->active = TRUE;
    ram->refs = 3; /* the box state, the encoder task and the caller */
    ram->taskParams = OS_TASK_DEFAULT_PARAMS;
    ram->taskParams.stackSize = 10 * 1024;
    ram->taskParams.priority = 0;

    /* one stream per box: a file stream of the box ends as well */
    stream_ram_stop(stream_ctx, TRUE);
    stream_ctx->active = FALSE;
    mutex_lock(MUTEX_STREAM_RAM);
    stream_ctx->ram = ram;
    mutex_unlock(MUTEX_STREAM_RAM);

    if (osCreateTask("stream_ram", stream_ram_task, ram, &ram->taskParams) == OS_INVALID_TASK_ID)
    {
        TRACE_ERROR("Could not start the encoder of the RAM stream\r\n");
        ram->quit = TRUE;
        stream_buffer_close(ram->buffer, FALSE);
        stream_ram_unref(ram); /* the task's */
        stream_ram_stop(stream_ctx, TRUE);
        stream_ram_unref(ram);
        return NULL;
    }
    TRACE_INFO("RAM stream of %s from %s, %" PRIuSIZE " bytes\r\n", ruid, ram->source, capacity);
    return ram;
}

void stream_ram_prepare(client_ctx_t *client_ctx, const char *ruid)
{
    if (!stream_ram_wanted(client_ctx->settings, ruid))
    {
        return;
    }
    char text[17];
    osStrncpy(text, ruid, sizeof(text) - 1);
    text[sizeof(text) - 1] = '\0';
    tonie_info_t *tonieInfo = getTonieInfoFromRuid(text, false, client_ctx->settings);
    if (tonieInfo == NULL)
    {
        return;
    }
    if (tonieInfo->json._source_type == CT_SOURCE_STREAM)
    {
        /* without the sweep, which drops the start of the stream: only a request does that */
        stream_ram_t *ram = stream_ram_start(client_ctx, tonieInfo, text, FALSE, FALSE);
        if (ram != NULL)
        {
            stream_ram_unref(ram);
        }
    }
    freeTonieInfo(tonieInfo);
}

error_t stream_ram_serve(HttpConnection *connection, client_ctx_t *client_ctx, tonie_info_t *tonieInfo, const char *ruid)
{
    settings_t *settings = client_ctx->settings;
    stream_ctx_t *stream_ctx = &client_ctx->state->box.stream_ctx;
    uint32_t size = settings->encode.stream_max_size;
    /* only a box that keeps the stream in RAM is told not to store it; any other box writes it to its card as
       before, so content that must stay off every disk is never sent to it */
    bool_t noStore = cfw_box_ram_stream(settings);
    uint32_t offset = connection->request.Range.start;
    error_t error;

    /* the stream the box had, when it holds the position asked for: a broken connection continues */
    stream_ram_t *ram = NULL;
    bool_t past_end = FALSE;
    mutex_lock(MUTEX_STREAM_RAM);
    /* the box asks in lower case, a stream prepared for a play command has its RUID in upper case */
    if (stream_ctx->ram != NULL && !osStrcasecmp(stream_ctx->ram->ruid, ruid) && offset < size &&
        stream_buffer_holds(stream_ctx->ram->buffer, offset) &&
        /* one prepared in vain, such as from a source that was not ready yet, starts again */
        (stream_ctx->ram->served || !stream_ctx->ram->quit || stream_ctx->ram->error == NO_ERROR))
    {
        /* a stream whose source ended has nothing behind its end */
        past_end = offset >= TONIEFILE_FRAME_SIZE && stream_buffer_closed(stream_ctx->ram->buffer, NULL) &&
                   offset >= stream_buffer_end(stream_ctx->ram->buffer);
        /* attached at once: from here on the encoder no longer gives up */
        if (!past_end && stream_buffer_attach(stream_ctx->ram->buffer))
        {
            ram = stream_ctx->ram;
            ram->refs++;
            ram->served = TRUE;
        }
    }
    mutex_unlock(MUTEX_STREAM_RAM);

    if (past_end)
    {
        httpPrepareHeader(connection, NULL, 0);
        connection->response.statusCode = 416;
        connection->response.noStore = noStore;
        return httpWriteResponse(connection, NULL, 0, false);
    }

    bool_t started = FALSE;
    if (ram == NULL)
    {
        if (offset != 0)
        {
            /* not in RAM (any more): the box starts the stream again from its beginning */
            TRACE_INFO("RAM stream of %s does not hold %" PRIu32 "\r\n", ruid, offset);
            stream_ram_stop(stream_ctx, TRUE);
            httpPrepareHeader(connection, NULL, 0);
            connection->response.statusCode = 416;
            connection->response.noStore = noStore;
            return httpWriteResponse(connection, NULL, 0, false);
        }
        bool_t sweep = settings->encode.ffmpeg_sweep_startup_buffer && !cfw_is_virtual_ruid(ruid);
        ram = stream_ram_start(client_ctx, tonieInfo, ruid, sweep, TRUE);
        if (ram == NULL)
        {
            return ERROR_OUT_OF_MEMORY;
        }
        started = TRUE;
        stream_buffer_attach(ram->buffer);
        if (sweep)
        {
            osDelayTask(settings->encode.ffmpeg_sweep_delay_ms);
            ram->sweep = FALSE;
        }
        osDelayTask(settings->encode.ffmpeg_stream_buffer_ms);
    }
    stream_ctx->stop_on_playback_stop = TRUE;
    stream_buffer_t *buffer = ram->buffer;
    stream_buffer_retain(buffer);
    stream_ram_unref(ram);
    TRACE_INFO("Serve RAM stream of %s from %" PRIu32 "%s\r\n", ruid, offset, started ? "" : ", continued");

    /* announced with the largest size, as a stream in a file: the box reads until the connection ends. The
     * header says keep-alive only so that it carries the Content-Length a box needs; the connection is closed
     * after the stream */
    httpPrepareHeader(connection, NULL, 0);
    connection->response.keepAlive = TRUE;
    connection->response.chunkedEncoding = FALSE;
    connection->response.noStore = noStore;
    connection->response.contentType = "application/octet-stream";
    char range[64];
    if (offset != 0)
    {
        osSnprintf(range, sizeof(range), "bytes %" PRIu32 "-%" PRIu32 "/%" PRIu32, offset, size - 1, size);
        connection->response.contentRange = range;
        connection->response.statusCode = 206;
    }
    else
    {
        connection->response.statusCode = 200;
    }
    connection->response.contentLength = size - offset;
    error = httpWriteHeader(connection);
    connection->response.contentRange = NULL;

    uint32_t pos = offset;
    while (error == NO_ERROR && pos < size)
    {
        size_t got = 0;
        size_t max = size - pos < HTTP_SERVER_BUFFER_SIZE ? size - pos : HTTP_SERVER_BUFFER_SIZE;
        error_t read = stream_buffer_read(buffer, pos, connection->buffer, max, &got, STREAM_RAM_WAIT_MS);
        if (read == ERROR_TIMEOUT)
        {
            continue;
        }
        if (read != NO_ERROR)
        {
            /* the end of the stream, or the encoder stopped: only the end of the connection tells the box */
            break;
        }
        error = httpWriteStream(connection, connection->buffer, got);
        pos += (uint32_t)got;
    }
    /* the stream ends before the size it was announced with: only the end of the connection tells the box */
    connection->response.keepAlive = FALSE;
    if (error == NO_ERROR)
    {
        error = httpCloseStream(connection);
    }
    stream_buffer_detach(buffer);
    stream_buffer_release(buffer);
    TRACE_INFO("RAM stream of %s sent up to %" PRIu32 "%s\r\n", ruid, pos, error ? " (connection lost)" : "");
    return error;
}
