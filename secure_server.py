# secure_server.py
# Pseudocode for Secure TLS Server Preventing MITM Attacks

def secure_server_start():
    load_server_private_key()
    load_server_certificate()
    load_certificate_chain()

    tls_context = create_tls_context()
    tls_context.set_min_version("TLS1.2")
    tls_context.disable_legacy_protocols()
    tls_context.set_cipher_suites([
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256"
    ])

    enable_ecdhe_key_exchange()

    start_server(port=443)

    while server_running():
        client_connection = accept_connection()

        if not perform_tls_handshake():
            terminate_connection(client_connection)
            continue

        encrypted_request = receive()
        decrypted_request = decrypt(encrypted_request, session_key())

        response = process_request(decrypted_request)

        encrypted_response = encrypt(response, session_key())
        send(encrypted_response)
