"""Ten public projects, labelled by reading the code before the finder was written.

Each number is the line where a statement starts that makes, loads or uses a key a
quantum computer could break, through the `cryptography` library. Imports, saving a
key to bytes, and ordinary AES or ChaCha calls are not labelled.
"""

PROJECTS = [
    ("70marom/ProText", "1e800da", {
        "client/rsa.py": [14, 24, 31, 40, 52, 67, 93, 105],
        "server/rsa_server.py": [16, 21, 32, 43, 56, 68, 86, 90],
    }),
    ("JakubWawrzola/deskmate", "fc89049", {"custom_components/deskmate_link/crypto.py": [164, 172]}),
    ("LK-BLOG/MollyPaw", "1685160", {"agent/relay/crypto.py": [205, 222, 239, 240, 241]}),
    ("Mr3bd/Three-way-handshake-using-socket-python", "7eebf93", {"utilities.py": [92, 133, 135, 181, 203]}),
    ("binary-signal/crypto-messaging", "4902e1d", {"rsa_module.py": [61, 72, 84, 123, 143, 158, 172]}),
    ("kougen/email-signer-api", "a9b443f", {"backend/rsa.py": [8, 15, 55, 62, 79, 89, 111]}),
    ("mdevalk/ehds-crypto-permit", "b53d7ba", {"demo_rsa.py": [19, 33, 37, 71, 101, 144, 162]}),
    ("robinske/rsa-example", "fdc4101", {"rsa_encrypt.py": [14, 22, 34], "rsa_sign.py": [14, 21, 35]}),
    ("mirazbakis/AltPair", "70e442f", {"altpair/crypto.py": [94, 99, 104, 109, 113, 118, 133]}),
    ("netomx/securecall", "96aff06", {"tools/kalloq_crypto.py": [21, 38, 42, 79]}),
]
