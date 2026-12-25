/* Deletes the virtual tonies nothing needs any more: a stream tonie of an earlier play with a URL whose
   deletion at the next play was missed (a box state lost, a restart in between), and the tonie of a
   library file that is gone or has another audio id now. TeddyCloud then answers the box's freshness
   check for it with "outdated", so the box frees its copy on the card first. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cfw_internal.h"
#include "debug.h"
#include "fs_ext.h"
#include "os_port.h"
#include "server_helpers.h"

/* a stream tonie younger than this may still be on its way into its box's state */
#define PURGE_MIN_AGE 3600
#define PURGE_INTERVAL (24 * 3600)
#define PURGE_FIRST_DELAY 60

static bool running;

static bool listed(const uint64_t *ruids, size_t count, uint64_t ruid)
{
    for (size_t i = 0; i < count; i++)
    {
        if (ruids[i] == ruid)
        {
            return true;
        }
    }
    return false;
}

/* the source of a content entry, NULL without one; to be freed */
static char *entry_source(const char *path)
{
    size_t length = 0;
    char *text = (char *)cfw_read_file(path, 64 * 1024, &length);
    cJSON *json = text ? cJSON_ParseWithLength(text, length) : NULL;
    const char *source = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, "source"));
    char *copy = source ? strdup(source) : NULL;
    cJSON_Delete(json);
    osFreeMem(text);
    return copy;
}

/* the virtual tonie of a library file plays the audio id its RUID starts with */
static bool library_tonie_stale(const char *source, uint64_t ruid)
{
    return cfw_library_audio_id(source) != (uint32_t)(ruid >> 32);
}

/* a library that cannot be read (a share not mounted) says nothing about its files */
static bool library_readable(void)
{
    const char *library = get_settings()->internal.librarydirfull;
    return library != NULL && library[0] != '\0' && fsDirExists(library);
}

static void purge_dir(settings_t *settings, const uint64_t *keep, size_t keepCount, bool libraryChecked, cfw_purge_result_t *result)
{
    const char *contentDir = settings->internal.contentdirfull;
    FsDir *top = contentDir ? fsOpenDir(contentDir) : NULL;
    FsDirEntry upper;
    time_t now = time(NULL);
    while (top != NULL && fsReadDir(top, &upper) == NO_ERROR)
    {
        if (osStrlen(upper.name) != 8)
        {
            continue;
        }
        char text[17];
        osSprintf(text, "%.8s" CFW_VIRTUAL_RUID_SUFFIX, upper.name);
        uint64_t ruid;
        if (!cfw_parse_ruid(text, &ruid))
        {
            continue;
        }
        char *path = custom_asprintf("%s%c%s%c%s.json", contentDir, PATH_SEPARATOR, upper.name, PATH_SEPARATOR, CFW_VIRTUAL_RUID_SUFFIX);
        bool exists = path && fsFileExists(path);
        char *source = exists ? entry_source(path) : NULL;
        osFreeMem(path);
        if (!exists)
        {
            continue;
        }
        bool library = source != NULL && !osStrncmp(source, "lib://", 6);
        /* the RUID of a stream tonie starts with the time of its play */
        bool young = (time_t)(ruid >> 32) + PURGE_MIN_AGE > now;
        if (!library && !young && !listed(keep, keepCount, ruid))
        {
            cfw_delete_virtual(settings, ruid);
            result->stream++;
        }
        else if (library && libraryChecked && library_tonie_stale(source, ruid))
        {
            cfw_delete_virtual(settings, ruid);
            result->library++;
        }
        osFreeMem(source);
    }
    if (top != NULL)
    {
        fsCloseDir(top);
    }
}

bool cfw_purge(cfw_purge_result_t *result)
{
    osMemset(result, 0, sizeof(*result));
    cfw_lock();
    bool busy = running;
    running = true;
    cfw_unlock();
    if (busy)
    {
        return false;
    }
    uint64_t *keep = NULL;
    size_t keepCount = cfw_stream_ruids(&keep);
    bool libraryChecked = library_readable();
    /* every content directory once, also when several boxes share one */
    const char *done[MAX_OVERLAYS];
    size_t doneCount = 0;
    for (uint8_t id = 0; id < MAX_OVERLAYS; id++)
    {
        settings_t *settings = get_settings_id(id);
        const char *dir = settings ? settings->internal.contentdirfull : NULL;
        if (settings == NULL || !settings->internal.config_used || dir == NULL || dir[0] == '\0')
        {
            continue;
        }
        bool seen = false;
        for (size_t i = 0; i < doneCount && !seen; i++)
        {
            seen = !osStrcmp(done[i], dir);
        }
        if (seen)
        {
            continue;
        }
        done[doneCount++] = dir;
        purge_dir(settings, keep, keepCount, libraryChecked, result);
    }
    osFreeMem(keep);
    TRACE_INFO("CFW: purge deleted %" PRIuSIZE " stream and %" PRIuSIZE " library tonies\r\n", result->stream, result->library);
    cfw_lock();
    running = false;
    cfw_unlock();
    return true;
}

static void purge_task(void *param)
{
    (void)param;
    cfw_purge_result_t result;
    cfw_purge(&result);
    osDeleteTask(OS_SELF_TASK_ID);
}

void cfw_purge_loop(void)
{
    static time_t last;
    if (!cfw_enabled(get_settings()))
    {
        return;
    }
    time_t now = time(NULL);
    if (last == 0)
    {
        last = now - PURGE_INTERVAL + PURGE_FIRST_DELAY;
    }
    if (now - last < PURGE_INTERVAL)
    {
        return;
    }
    last = now;
    OsTaskParameters taskParams = OS_TASK_DEFAULT_PARAMS;
    taskParams.stackSize = 64 * 1024;
    osCreateTask("CFW purge", &purge_task, NULL, &taskParams);
}
