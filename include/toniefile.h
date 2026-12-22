
#pragma once
#include <stdint.h>
#include "fs_ext.h"
#include "stream_buffer.h"
#include "proto/toniebox.pb.taf-header.pb-c.h"

#define OPUS_FRAME_SIZE_MS OPUS_FRAMESIZE_60_MS
#define OPUS_SAMPLING_RATE 48000
// #define OPUS_BIT_RATE 96000
#define OPUS_FRAME_SIZE OPUS_SAMPLING_RATE * 60 / 1000 /* samples: 60ms at 48kHz */
#define OPUS_CHANNELS 2
#define OPUS_PACKET_PAD 64
#define OPUS_PACKET_MINSIZE 64

#define TONIEFILE_FRAME_SIZE 4096
#define TONIEFILE_MAX_CHAPTERS 100
#define TONIEFILE_PAD_END 64

#define OGG_HEADER_LENGTH 27
/* max lacing values per ogg page (255), minus a safety margin for the packet
   that finally fills the block */
#define OGG_SEGMENTS_RESERVE 8
/*
    quint32 Signature;
    quint8 Version;
    quint8 Flags;
    quint64 GranulePosition;
    quint32 SerialNumber;
    quint32 SequenceNumber;
    quint32 Checksum;
    quint8 TotalSegments;
*/

#define TEDDY_BENCH_AUDIO_ID_DEDUCT 0x50000000
#define SPECIAL_AUDIO_ID_ONE 1

typedef struct toniefile_s toniefile_t;
typedef struct stream_ram_s stream_ram_t;

typedef struct
{
    bool_t active;
    size_t current_source;
    error_t error;
    OsTaskId taskId;
    bool_t quit;
    bool_t stop_on_playback_stop;
    OsTaskParameters taskParams;
    void *ctx;
    stream_ram_t *ram; /* the box's stream kept in RAM (stream_ram.c), NULL: none */
} stream_ctx_t;

typedef struct
{
    char *source;
    size_t skip_seconds;
    char *targetFile;
    bool_t append;
    bool_t sweep;
} ffmpeg_stream_ctx_t;

/* packs the header into the 4092 bytes after the length field, returns its size or 0; the type
   comes from the generated header, whose struct tag differs between protobuf-c versions */
size_t toniefile_header(uint8_t *buffer, size_t length, TonieboxAudioFileHeader *tafHeader);
/* the first of count new audio ids: the time like teddybench, but never one handed out before */
uint32_t toniefile_new_audio_ids(uint32_t count);
toniefile_t *toniefile_create(const char *fullPath, uint32_t audio_id, bool append, int32_t size);
/* a TAF written into a stream buffer instead of a file, while *active stays true */
toniefile_t *toniefile_create_buffer(stream_buffer_t *buffer, const volatile bool_t *active, uint32_t audio_id, int32_t size);
error_t toniefile_close(toniefile_t *ctx);
error_t toniefile_encode(toniefile_t *ctx, int16_t *sample_buffer, size_t samples_available);
/* fills the last block with silence and an end of stream page, so a box reading the file while it is written ends there */
error_t toniefile_finish(toniefile_t *ctx);
/* whether the file of a stream ends with a whole block whose last page ends the stream; size gets the file's size */
bool toniefile_stream_ended(const char *fullPath, uint32_t *size);
error_t toniefile_write_header(toniefile_t *ctx);
error_t toniefile_new_chapter(toniefile_t *ctx);

bool toniefile_is_valid(const char *file_path);

FILE *ffmpeg_decode_audio_start(const char *input_source);
FILE *ffmpeg_decode_audio_start_skip(const char *input_source, size_t skip_seconds, size_t skip_bytes);
error_t ffmpeg_decode_audio_end(FILE *ffmpeg_pipe, error_t error);
error_t ffmpeg_decode_audio(FILE *ffmpeg_pipe, int16_t *buffer, size_t size, size_t *blocks_read);
error_t ffmpeg_stream(char source[99][PATH_LEN], size_t source_len, size_t *current_source, const char *target_taf, size_t skip_seconds, bool_t *active, bool_t *sweep, bool_t append, bool_t isStream);
/* encodes a stream source into a stream buffer, which it closes at the end (ended when the source ended) */
error_t ffmpeg_stream_to_buffer(const char *source, size_t skip_seconds, stream_buffer_t *buffer, bool_t *active, bool_t *sweep);
error_t ffmpeg_convert(char source[99][PATH_LEN], size_t source_len, size_t *current_source, const char *target_taf, size_t skip_seconds);
void ffmpeg_stream_task(void *param);
