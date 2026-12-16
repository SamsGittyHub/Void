package app.void

/**
 * The relay this build talks to, named in exactly one place so the Tor attach
 * call and every invitation made here cannot disagree about it.
 *
 * The relay on Railway (D-049), reached only through this onion address, which
 * is its public key. iOS's `RelayConfig` holds the same values.
 */
object RelayConfig {
    const val ONION_ADDRESS = "cs32buogi5cfmvfakpq3d5kyfrzf7kqguauzictsvtcjqfgqjrpwozyd.onion"
    const val PORT = 9443

    /**
     * How an invitation names the relay it is parked on — the same string
     * `void_engine_attach_tor` records. Passed explicitly when making an
     * invitation, so one can be made before Tor has connected.
     */
    const val ADDRESS = "$ONION_ADDRESS:$PORT"
}
