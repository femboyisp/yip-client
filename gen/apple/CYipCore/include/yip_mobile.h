#ifndef YIP_MOBILE_H
#define YIP_MOBILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YIP_MOBILE_DEFAULT_MTU 1380

/**
 * Opaque handle representing an active mobile VPN tunnel instance. It is a
 * number, not an address: never read through it. Calls with a handle that was
 * destroyed fail and do nothing.
 */
typedef struct YipMobileHandle YipMobileHandle;

/**
 * Creates and initializes a mobile tunnel instance from a JSON configuration string.
 *
 * @param config_json Null-terminated UTF-8 JSON string matching MobileConfig schema.
 * @return Opaque pointer to YipMobileHandle on success, or NULL if config is invalid or socket binding fails.
 */
YipMobileHandle *yip_mobile_tunnel_create(const char *config_json);

/**
 * Starts or verifies running status of the mobile tunnel event loop.
 *
 * @param handle Valid pointer returned by yip_mobile_tunnel_create.
 * @return 0 on success, or negative value on failure.
 */
int yip_mobile_tunnel_start(YipMobileHandle *handle);

/**
 * Injects an outbound raw IP packet from the OS (e.g. NEPacketTunnelFlow) into the tunnel.
 *
 * @param handle Valid pointer returned by yip_mobile_tunnel_create.
 * @param data Pointer to raw IP packet bytes.
 * @param len Length of packet in bytes.
 * @return 0 on success, or -1 on error (null pointer, invalid length, or queue full).
 */
int yip_mobile_tunnel_feed_packet(YipMobileHandle *handle, const uint8_t *data, size_t len);

/**
 * Polls for a decrypted inbound raw IP packet ready to be written to the OS TUN interface.
 *
 * @param handle Valid pointer returned by yip_mobile_tunnel_create.
 * @param out_buf Buffer to receive the decrypted packet.
 * @param max_len Maximum capacity of out_buf in bytes.
 * @return Number of bytes written to out_buf (> 0) on success, 0 if queue is empty, or -1 on error.
 */
int yip_mobile_tunnel_poll_inbound(YipMobileHandle *handle, uint8_t *out_buf, size_t max_len);

/**
 * Queries current tunnel performance and security metrics snapshot as a JSON string.
 * The returned string is heap-allocated and MUST be freed with yip_mobile_tunnel_free_string.
 *
 * @param handle Valid pointer returned by yip_mobile_tunnel_create.
 * @return Null-terminated JSON string, or NULL on failure.
 */
const char *yip_mobile_tunnel_get_stats(YipMobileHandle *handle);

/**
 * Frees a string previously returned by yip_mobile_tunnel_get_stats.
 *
 * @param ptr Pointer to string to free. NULL is safely ignored.
 */
void yip_mobile_tunnel_free_string(const char *ptr);

/**
 * Triggers rendezvous peer lookups for a JSON array of 32-char hex node IDs.
 *
 * @param handle Valid pointer returned by yip_mobile_tunnel_create.
 * @param peer_ids_json Null-terminated JSON array of hex node IDs.
 * @return Number of queued lookups, or negative error code on failure.
 */
int yip_mobile_tunnel_lookup_peers(YipMobileHandle *handle, const char *peer_ids_json);

/**
 * Says why the last yip_mobile_tunnel_create returned NULL.
 *
 * @return Text to free with yip_mobile_tunnel_free_string, or NULL if no reason is known.
 */
const char *yip_mobile_tunnel_create_error(void);

/**
 * Tells the tunnel that the device changed networks or woke up: it opens a new
 * socket and contacts its relays and peers at once. Sessions stay.
 *
 * @param handle Pointer to tunnel handle. NULL is safely ignored.
 */
void yip_mobile_tunnel_network_changed(YipMobileHandle *handle);

/**
 * Stops an active mobile tunnel.
 *
 * @param handle Pointer to tunnel handle. NULL is safely ignored.
 */
void yip_mobile_tunnel_stop(YipMobileHandle *handle);

/**
 * Stops the tunnel and deallocates the YipMobileHandle.
 *
 * @param handle Pointer to tunnel handle to destroy. NULL is safely ignored.
 */
void yip_mobile_tunnel_destroy(YipMobileHandle *handle);

/**
 * Starts an in-app user-space SOCKS5/HTTP proxy forwarder on 127.0.0.1:<port>.
 *
 * @param handle Valid pointer returned by yip_mobile_tunnel_create.
 * @param port Local TCP port to bind (typically 1080). If 0, default 1080 is used.
 * @return 0 on success, or negative error code on failure.
 */
int yip_mobile_start_proxy(YipMobileHandle *handle, uint16_t port);

/**
 * Stops any active in-app user-space proxy forwarder.
 *
 * @param handle Valid pointer returned by yip_mobile_tunnel_create. NULL is safely ignored.
 */
void yip_mobile_stop_proxy(YipMobileHandle *handle);

/**
 * Checks if an in-app user-space proxy forwarder is currently running.
 *
 * @param handle Valid pointer returned by yip_mobile_tunnel_create.
 * @return 1 if running, 0 if stopped or on invalid handle.
 */
int yip_mobile_is_proxy_running(YipMobileHandle *handle);

/**
 * Runs one key-backup request (#114): a JSON object with an "op" field
 * (generate_phrase, quiz, seal, verify, status, preview, restore). Returns a
 * JSON reply {"ok":true,"value":...} or {"ok":false,"error":"..."}; NULL only
 * if the argument is NULL or not UTF-8. The phrase is never stored.
 * The caller MUST free the returned pointer using yip_mobile_tunnel_free_string.
 */
const char *yip_mobile_key_backup(const char *request_json);

/**
 * Builds the signed JSON body for POST https://yipmesh.tech/api/mesh/peers/register
 * (CA-issued member cert plus an Ed25519 signature by the member signing key).
 * The caller MUST free the returned pointer using yip_mobile_tunnel_free_string.
 *
 * @return Null-terminated JSON string, or NULL if an argument is missing or invalid.
 */
const char *yip_mobile_build_peer_register_body(const char *network_id,
                                                const char *node_id,
                                                const char *overlay_ipv6,
                                                const char *cert_hex,
                                                uint64_t timestamp_ms,
                                                const char *member_sign_private_hex);

#ifdef __cplusplus
}
#endif

#endif /* YIP_MOBILE_H */
