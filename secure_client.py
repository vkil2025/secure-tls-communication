# secure_client.py
# Pseudocode for Secure TLS Client Preventing MITM Attacks

def secure_client_connect(server_url):
    allowed_tls_versions = ["TLS1.3", "TLS1.2"]
    strong_cipher_suites = [
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256"
    ]

    tls_context = create_tls_context()
    tls_context.set_min_version("TLS1.2")
    tls_context.disable_legacy_protocols()
    tls_context.set_cipher_suites(strong_cipher_suites)

    load_trusted_ca_store()

    enable_certificate_chain_validation()
    enable_hostname_verification()
    enable_ocsp_revocation_check()

    connection = tls_context.connect(server_url)

    if certificate_invalid() or hostname_mismatch() or certificate_revoked():
        abort_connection()
        return "Connection terminated due to validation failure"

    perform_ecdhe_key_exchange()

    if handshake_successful():
        print("Secure TLS session established")

    encrypted_data = encrypt("Sensitive Data", session_key())
    send(encrypted_data)

    encrypted_response = receive()
    decrypted_response = decrypt(encrypted_response, session_key())

    return decrypted_response
