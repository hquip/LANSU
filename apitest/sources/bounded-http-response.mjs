import { StringDecoder } from 'node:string_decoder';

const DEFAULT_RESPONSE_BYTES = 512 * 1024;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

export function responseByteLimit(value) {
  const number = Number(value);
  return Number.isFinite(number) && number >= 1
    ? Math.min(Math.floor(number), MAX_RESPONSE_BYTES)
    : DEFAULT_RESPONSE_BYTES;
}

function responseError(code) {
  const error = new Error('HTTP response could not be completely received.');
  error.code = code;
  return error;
}

// StringDecoder retains an unfinished UTF-8 sequence instead of replacing it
// at a preview boundary. Invalid bytes in the actual response still decode
// normally; their replacement characters must also fit the output budget.
function decodePreview(bytes, limit, truncated) {
  const decoder = new StringDecoder('utf8');
  let data = decoder.write(bytes);
  if (!truncated) data += decoder.end();
  if (data.charCodeAt(0) === 0xFEFF) data = data.slice(1);
  const encoded = Buffer.from(data, 'utf8');
  if (encoded.length > limit) {
    data = new StringDecoder('utf8').write(encoded.subarray(0, limit));
    truncated = true;
  }
  return { data, truncated, bodyBytes: Buffer.byteLength(data, 'utf8') };
}

/** Consume already-decompressed bytes; never buffer the complete large body. */
export function readBoundedResponse(stream, { maxBytes, signal, cancel } = {}) {
  const limit = responseByteLimit(maxBytes);
  return new Promise((resolve, reject) => {
    let retained = 0, settled = false;
    const chunks = [];
    const cleanup = () => {
      stream.removeListener('data', onData);
      stream.removeListener('end', onEnd);
      stream.removeListener('aborted', onAborted);
      stream.removeListener('close', onClose);
      signal?.removeEventListener('abort', onAbort);
      // Abort/destroy can emit an error after this promise has settled.
      // Keep the error listener until close, but never reject twice.
      if (stream.closed) stream.removeListener('error', onError);
      else stream.once('close', () => stream.removeListener('error', onError));
    };
    const fail = error => {
      if (settled) return;
      settled = true;
      cleanup();
      stream.destroy();
      reject(error);
    };
    const finish = truncated => {
      if (settled) return;
      settled = true;
      cleanup();
      if (truncated) {
        // Destroy the decompressor first, then abort the underlying request;
        // either action alone is insufficient for every Axios adapter version.
        stream.pause();
        stream.destroy();
        cancel?.();
      }
      resolve(decodePreview(Buffer.concat(chunks, retained), limit, truncated));
    };
    function onData(chunk) {
      if (settled) return;
      if (!Buffer.isBuffer(chunk) && !(chunk instanceof Uint8Array)) {
        fail(responseError('ERR_BAD_RESPONSE'));
        return;
      }
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const room = limit - retained;
      if (room > 0) {
        const count = Math.min(room, bytes.length);
        // Copy the retained prefix; do not retain a giant chunk's backing store.
        chunks.push(Buffer.from(bytes.subarray(0, count)));
        retained += count;
      }
      // Equality alone cannot prove truncation: an exact-limit body may end.
      if (bytes.length > room) finish(true);
    }
    function onEnd() { finish(false); }
    function onError(error) { fail(error); }
    function onAborted() { fail(responseError('ERR_BAD_RESPONSE')); }
    function onClose() { if (!settled) fail(responseError('ERR_BAD_RESPONSE')); }
    function onAbort() { fail(responseError('ERR_CANCELED')); }
    stream.on('error', onError);
    stream.on('end', onEnd);
    stream.on('aborted', onAborted);
    stream.on('close', onClose);
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) onAbort();
    else if (stream.destroyed) fail(responseError('ERR_BAD_RESPONSE'));
    else stream.on('data', onData);
  });
}

/** Axios keeps redirects/auth/proxy/request transforms; only reception changes. */
export async function requestBoundedResponse(request, config, maxBytes) {
  const controller = new AbortController();
  const originalSignal = config.signal;
  const onAbort = () => controller.abort();
  originalSignal?.addEventListener('abort', onAbort, { once: true });
  if (originalSignal?.aborted) onAbort();
  try {
    const response = await request({
      ...config,
      signal: controller.signal,
      responseType: 'stream',
      // Preserve the received JSON text, avoiding parsing and pretty-print growth.
      transformResponse: [data => data]
    });
    const body = await readBoundedResponse(response.data, {
      maxBytes, signal: controller.signal, cancel: () => controller.abort()
    });
    return { response, ...body };
  } catch (error) {
    controller.abort();
    throw error;
  } finally {
    originalSignal?.removeEventListener('abort', onAbort);
  }
}

const ERROR_MESSAGES = {
  ERR_CANCELED: 'HTTP request was canceled or reached its timeout.',
  ECONNABORTED: 'HTTP request timed out or was aborted.',
  ETIMEDOUT: 'HTTP request timed out.',
  ECONNRESET: 'HTTP connection was reset.',
  ECONNREFUSED: 'HTTP connection was refused.',
  ENOTFOUND: 'HTTP host could not be resolved.',
  EAI_AGAIN: 'HTTP host resolution temporarily failed.',
  ERR_BAD_RESPONSE: 'HTTP response could not be completely received.',
  ERR_BAD_REQUEST: 'HTTP request could not be sent.',
  ERR_INVALID_URL: 'HTTP request URL is invalid.',
  ERR_BAD_OPTION_VALUE: 'HTTP request option is invalid.',
  ERR_FR_TOO_MANY_REDIRECTS: 'HTTP redirect limit was exceeded.',
  ERR_FR_MAX_BODY_LENGTH_EXCEEDED: 'HTTP request body limit was exceeded.',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'HTTP TLS certificate verification failed.',
  SELF_SIGNED_CERT_IN_CHAIN: 'HTTP TLS certificate verification failed.',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'HTTP TLS certificate verification failed.',
  CERT_HAS_EXPIRED: 'HTTP TLS certificate verification failed.',
  ERR_TLS_CERT_ALTNAME_INVALID: 'HTTP TLS certificate verification failed.'
};

// Axios error.message/config/request may contain URL credentials or headers.
// Only stable, known error codes are returned; no raw diagnostic is echoed.
export function safeHttpError(error) {
  const code = Object.hasOwn(ERROR_MESSAGES, error?.code) ? error.code : 'HTTP_REQUEST_FAILED';
  return { error: ERROR_MESSAGES[code] || 'HTTP request failed.', code };
}
