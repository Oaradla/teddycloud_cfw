#ifndef __TLS_ADAPTER_H__
#define __TLS_ADAPTER_H__

#include <stdbool.h>
#include <stdint.h>      // for uint8_t
#include "error.h"
#include "tls.h"         // for TlsCache, TlsContext, _TlsContext (ptr only)

error_t tls_adapter_deinit();
error_t tls_adapter_init();

extern TlsCache *tlsCache;


void tls_context_key_log_init(TlsContext *context);
/* logs how long the handshake of a client without SNI took (the boxes send none) and its cipher suite */
void tls_log_session(TlsContext *context, systime_t duration);
error_t load_cert(const char *dest_var, const char *src_file, const char *src_var, uint8_t settingsId);
/* reads a PEM or DER file as PEM text; the buffer is freed with free() */
error_t read_certificate(const char_t *filename, char_t **buffer, size_t *length);

/* SHA-256 (hex) and subject common name of a PEM certificate */
bool tls_cert_fingerprint(const char_t *pem, char_t sha256[65], char_t *subject, size_t subjectSize);

#endif
